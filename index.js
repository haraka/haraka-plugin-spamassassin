// Call spamassassin via spamd

import net from 'node:net'

import * as net_utils from '@haraka/net-utils'
import * as utils from '@haraka/utils'

export function register() {
  this.load_spamassassin_ini()
  // explicit hook (not magic hook_data_post) so the plugin can be inherited;
  // don't rename. guarded so inheritors don't re-register. haraka/Haraka#3604
  if (this.name === 'spamassassin')
    this.register_hook('data_post', 'spamassassin_data_post')
}

export function load_spamassassin_ini() {
  this.cfg = this.config.get(
    'spamassassin.ini',
    {
      booleans: [
        '+add_headers',
        '+check.authenticated',
        '+check.private_ip',
        '+check.local_ip',
        '+check.relay',

        '-defer.error',
        '-defer.connect_timeout',
        '-defer.scan_timeout',
      ],
    },
    () => {
      this.load_spamassassin_ini()
    },
  )

  const defaults = {
    spamd_socket: 'localhost:783',
    max_size: 500000,
    old_headers_action: 'rename',
    subject_prefix: '*** SPAM ***',
    spamc_auth_header: 'X-Haraka-Relay',
  }

  for (const key in defaults) {
    if (this.cfg.main[key]) continue
    this.cfg.main[key] = defaults[key]
  }

  for (const item of [
    'reject_threshold',
    'relay_reject_threshold',
    'munge_subject_threshold',
    'max_size',
  ]) {
    if (!this.cfg.main[item]) continue
    this.cfg.main[item] = Number(this.cfg.main[item])
  }
}

// [defer.* setting, DENYSOFT message] for each kind of scan failure
const DEFERRALS = {
  SPAMD_CONNECT_TIMEOUT: ['connect_timeout', 'spamd connect timeout'],
  SPAMD_SCAN_TIMEOUT: ['scan_timeout', 'spamd scan timeout'],
}

export async function spamassassin_data_post(next, connection) {
  if (this.should_skip(connection)) return next()

  const txn = connection.transaction
  txn.remove_header(this.cfg.main.spamc_auth_header) // just to be safe

  const start = Date.now()
  let raw
  try {
    const username = this.get_spamd_username(connection)
    const headers = this.get_spamd_headers(connection, username)
    raw = await this.scan(connection, headers)
  } catch (err) {
    connection.transaction?.results.add(this, { err: err.message })
    const [setting, msg] = DEFERRALS[err.code] ?? ['error', 'spamd scan error']
    if (this.cfg.defer?.[setting]) return next(DENYSOFT, msg)
    return next()
  }

  if (!connection.transaction) return next() // client gone
  const spamd_response = this.parse_spamassassin(raw)
  next(...this.handle_spamassassin(connection, spamd_response, start))
}

/**
 * Sends the transaction's message to spamd.
 * @param {object} connection
 * @param {string[]} headers the SPAMC request headers
 * @returns {Promise<string>} spamd's reply; '' if the transaction went away.
 *   Rejects on a socket error, or with code SPAMD_CONNECT_TIMEOUT or SPAMD_SCAN_TIMEOUT.
 */
export function scan(connection, headers) {
  const txn = connection.transaction
  const { main } = this.cfg
  return new Promise((resolve, reject) => {
    const ep = net_utils.endpoint(main.spamd_socket, 783)
    if (ep instanceof Error) throw ep

    const socket = new net.Socket()
    net_utils.add_line_processor(socket)
    const lines = []
    let connected = false
    let piping = false

    // The idle timeouts below can outlast Haraka's hook timeout, which would
    // DENYSOFT regardless of the defer.* settings. Stop a second short of
    // it, or at half of it when that is shorter.
    const hook_ms = (this.timeout || 30) * 1000
    const deadline = setTimeout(
      () => socket.emit('timeout'),
      Math.max(hook_ms - 1000, hook_ms / 2),
    )

    const finish = (err) => {
      clearTimeout(deadline)
      // unpipe() before destroy(): haraka/message-stream#22. Only our own
      // pipe: if pipe() threw, the stream belongs to someone else.
      if (piping) txn.message_stream.unpipe()
      if (!socket.destroyed) socket.destroy()
      if (err) reject(err)
      else resolve(lines.join('\n'))
    }
    const fail = (code, message) =>
      finish(Object.assign(new Error(message), { code }))

    socket.on('connect', () => {
      connected = true
      if (connection.transaction !== txn) return finish() // client gone
      socket.setTimeout((parseInt(main.results_timeout) || 300) * 1000)
      socket.write(`${headers.join('\r\n')}\r\n`)
      try {
        // throws if the stream is already being piped
        txn.message_stream.pipe(socket)
        piping = true
      } catch (err) {
        finish(err)
      }
    })
    socket.on('line', (line) => {
      connection.logprotocol(this, `Spamd C: ${line}`)
      lines.push(line.replace(/\r?\n/, ''))
    })
    socket.on('error', (err) =>
      finish(new Error(`socket error: ${err.message}`)),
    )
    socket.on('timeout', () => {
      if (connected) fail('SPAMD_SCAN_TIMEOUT', 'timeout waiting for results')
      else fail('SPAMD_CONNECT_TIMEOUT', 'socket connect timeout')
    })
    socket.once('end', () => finish())

    socket.setTimeout((parseInt(main.connect_timeout) || 30) * 1000)
    if (ep.path) socket.connect(ep.path)
    else socket.connect(ep.port, ep.host)
  })
}

// parse a raw spamd response into a result object. reusable by inheriting
// plugins (e.g. @haraka/plugin-ecsd). See haraka/Haraka#3604.
export function parse_spamassassin(raw) {
  const spamd_response = { headers: {} }
  let state = 'line0'
  let last_header
  for (const line of String(raw).split(/\r?\n/)) {
    if (state === 'line0') {
      spamd_response.line0 = line
      state = 'response'
    } else if (state === 'response') {
      if (line.match(/\S/)) {
        const matches = line.match(
          /Spam: (True|False) ; (-?\d+\.\d) \/ (-?\d+\.\d)/,
        )
        if (matches) {
          spamd_response.flag = matches[1] === 'True'
          spamd_response.score = matches[2]
          spamd_response.reqd = matches[3]
        }
      } else {
        state = 'headers'
      }
    } else if (state === 'headers') {
      const m = line.match(/^X-Spam-([\x21-\x39\x3B-\x7E]+):\s*(.*)/)
      if (m) {
        last_header = m[1]
        spamd_response.headers[m[1]] = m[2]
        continue
      }
      let fold
      if (last_header && (fold = line.match(/^(\s+.*)/))) {
        spamd_response.headers[last_header] += `\r\n${fold[1]}`
        continue
      }
      last_header = ''
    }
  }
  extract_tests(spamd_response)
  return spamd_response
}

function extract_tests(spamd_response) {
  if (spamd_response.headers?.Tests) {
    spamd_response.tests = spamd_response.headers.Tests.replace(/\s/g, '')
    return
  }
  // SpamAssassin omits a space before autolearn= on folded header lines, so
  // don't match autolearn onwards.
  if (spamd_response.headers?.Status) {
    const tests = /tests=((?:(?!autolearn)[^ ])+)/.exec(
      spamd_response.headers.Status.replace(/\r?\n\t/g, ''),
    )
    if (tests) spamd_response.tests = tests[1]
  }
}

// handle a parsed spamd response (annotate + headers + reject decision).
// I/O-free so inheriting plugins can reuse it; returns next() args ([] = CONT).
// See haraka/Haraka#3604.
export function handle_spamassassin(connection, spamd_response, start) {
  const txn = connection.transaction
  if (!txn) return []

  txn.notes.spamassassin = spamd_response
  connection.results.add(this, {
    time: start === undefined ? undefined : (Date.now() - start) / 1000,
    flag: spamd_response.flag,
  })

  this.fixup_old_headers(txn)
  this.do_header_updates(connection, spamd_response)
  this.log_results(connection, spamd_response)

  const exceeds_err = this.score_too_high(connection, spamd_response)
  if (exceeds_err) return [DENY, exceeds_err]

  this.munge_subject(connection, spamd_response.score)
  return []
}

export function fixup_old_headers(txn) {
  const action = this.cfg.main.old_headers_action
  const { headers } = txn.notes.spamassassin

  let key
  switch (action) {
    case 'keep':
      break
    case 'drop':
      for (key in headers) {
        if (!key) continue
        txn.remove_header(`X-Spam-${key}`)
      }
      break
    // case 'rename':
    default:
      for (key in headers) {
        if (!key) continue
        key = `X-Spam-${key}`
        const old_val = txn.header.get(key)
        txn.remove_header(key)
        if (old_val) {
          // plugin.logdebug(plugin, `header: ${key}, ${old_val}`);
          txn.add_header(key.replace(/^X-/, 'X-Old-'), old_val)
        }
      }
      break
  }
}

export function munge_subject(conn, score) {
  const munge = this.cfg.main.munge_subject_threshold
  if (!munge) return
  if (parseFloat(score) < parseFloat(munge)) return

  const subj = conn.transaction.header.get('Subject')
  const subject_re = new RegExp(
    `^${utils.regexp_escape(this.cfg.main.subject_prefix)}`,
  )
  if (subject_re.test(subj)) return // prevent double munge

  conn.transaction.remove_header('Subject')
  conn.transaction.add_header(
    'Subject',
    `${this.cfg.main.subject_prefix} ${subj}`,
  )
}

export function do_header_updates(conn, spamd_response) {
  if (spamd_response.flag) {
    // X-Spam-Flag is added by SpamAssassin
    conn.transaction.remove_header('precedence')
    conn.transaction.add_header('Precedence', 'junk')
  }

  const modern = this.cfg.main.modern_status_syntax
  if (!this.cfg.main.add_headers) return

  for (const key in spamd_response.headers) {
    if (!key || key === '' || key === undefined) continue
    let val = spamd_response.headers[key]
    if (val === undefined) {
      val = ''
    }

    if (key === 'Status' && !modern) {
      const legacy = spamd_response.headers[key].replace(/ score=/, ' hits=')
      conn.transaction.add_header('X-Spam-Status', legacy)
      continue
    }
    if (val === '') continue
    conn.transaction.add_header(`X-Spam-${key}`, val)
  }
}

export function score_too_high(conn, spamd_response) {
  const { score } = spamd_response
  if (conn.relaying) {
    const rmax = this.cfg.main.relay_reject_threshold
    if (rmax && score >= rmax) {
      return 'spam score exceeded relay threshold'
    }
  }

  const max = this.cfg.main.reject_threshold
  if (max && score >= max) return 'spam score exceeded threshold'

  return ''
}

export function get_spamd_username(conn) {
  let user = conn.transaction.notes.spamd_user // 1st priority
  if (user && user !== undefined) return user

  if (!this.cfg.main.spamd_user) return 'default' // when not defined
  user = this.cfg.main.spamd_user

  // Enable per-user SA prefs
  if (user === 'first-recipient') {
    // special cases
    return conn.transaction.rcpt_to[0].address
  }
  if (user === 'all-recipients') {
    throw new Error('Unimplemented: spamd_user=all-recipients')
    // TODO: pass the message through SA for each recipient. Then apply
    // the least strict result to the connection. That is useful when
    // one user blacklists a sender that another user wants to get mail
    // from. If this is something you care about, this is the spot.
  }
  return user
}

export function get_spamd_headers(conn, username) {
  // http://svn.apache.org/repos/asf/spamassassin/trunk/spamd/PROTOCOL
  const headers = [
    'HEADERS SPAMC/1.4',
    `User: ${username}`,
    '',
    `X-Envelope-From: ${conn.transaction.mail_from.address}`,
    `X-Haraka-UUID: ${conn.transaction.uuid}`,
  ]
  if (conn.relaying) {
    headers.push(`${this.cfg.main.spamc_auth_header}: true`)
  }

  return headers
}

export function log_results(conn, spamd_response) {
  const cfg = this.cfg.main
  const reject_threshold = conn.relaying
    ? cfg.relay_reject_threshold || cfg.reject_threshold
    : cfg.reject_threshold

  const human_text =
    `status=${spamd_response.flag ? 'Yes' : 'No'}` +
    `, score=${spamd_response.score}` +
    `, required=${spamd_response.reqd}` +
    `, reject=${reject_threshold}` +
    `, tests="${spamd_response.tests}"`

  conn.transaction.results.add(this, {
    human: human_text,
    score: parseFloat(spamd_response.score),
    required: parseFloat(spamd_response.reqd),
    reject: reject_threshold,
    tests: spamd_response.tests,
    emit: true,
  })
}

export function should_skip(connection = {}) {
  const { transaction } = connection
  if (!transaction) return true

  // a message might be skipped for multiple reasons, store each in results
  let result = false // default

  const max = this.cfg.main.max_size
  if (max) {
    const size = connection.transaction.data_bytes
    if (size > max) {
      connection.transaction.results.add(this, {
        skip: `size ${utils.prettySize(size)} exceeds max: ${utils.prettySize(max)}`,
      })
      result = true
    }
  }

  if (this.cfg.check.authenticated == false && connection.notes.auth_user) {
    connection.transaction.results.add(this, { skip: 'authed' })
    result = true
  }

  if (this.cfg.check.relay == false && connection.relaying) {
    connection.transaction.results.add(this, { skip: 'relay' })
    result = true
  }

  if (this.cfg.check.local_ip == false && connection.remote.is_local) {
    connection.transaction.results.add(this, { skip: 'local_ip' })
    result = true
  }

  if (this.cfg.check.private_ip == false && connection.remote.is_private) {
    if (this.cfg.check.local_ip == true && connection.remote.is_local) {
      // local IPs are included in private IPs
    } else {
      connection.transaction.results.add(this, { skip: 'private_ip' })
      result = true
    }
  }

  return result
}
