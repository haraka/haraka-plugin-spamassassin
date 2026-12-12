import assert from 'node:assert'
import net from 'node:net'
import { PassThrough } from 'node:stream'
import { afterEach, beforeEach, describe, it } from 'node:test'

import { Address } from '@haraka/email-address'
import { makeConnection, makePlugin } from '@haraka/test-fixtures'

const fx = {}

const _set_up = (t, done) => {
  fx.plugin = makePlugin('spamassassin', { register: false })
  fx.plugin.cfg = {
    main: {
      spamc_auth_header: 'X-Haraka-Relaying123',
    },
    check: {},
  }

  fx.connection = makeConnection({ withTxn: true })

  done()
}

describe('spamassassin', () => {
  beforeEach(_set_up)

  describe('register', () => {
    it('loads the spamassassin plugin', () => {
      assert.equal('spamassassin', fx.plugin.name)
    })

    it('register loads spamassassin.ini', () => {
      fx.plugin.register()
      assert.ok(fx.plugin.cfg)
      assert.ok(fx.plugin.cfg.main.spamd_socket)
    })
  })

  describe('load_spamassassin_ini', () => {
    beforeEach(_set_up)

    it('loads spamassassin.ini', () => {
      assert.equal(undefined, fx.plugin.cfg.main.spamd_socket)
      fx.plugin.load_spamassassin_ini()
      assert.ok(fx.plugin.cfg.main.spamd_socket)
      assert.equal(fx.plugin.cfg.main.spamc_auth_header, 'X-Haraka-Relay')
    })
  })

  describe('should_skip', () => {
    it('max_size not set', () => {
      assert.equal(false, fx.plugin.should_skip(fx.connection))
    })

    it('max_size 10, data_bytes 9 = false', () => {
      fx.plugin.cfg.main = { max_size: 10 }
      fx.connection.transaction.data_bytes = 9
      assert.equal(false, fx.plugin.should_skip(fx.connection))
    })

    it('max_size 10, data_bytes 11 = true', () => {
      fx.plugin.cfg.main = { max_size: 10 }
      fx.connection.transaction.data_bytes = 11
      assert.equal(true, fx.plugin.should_skip(fx.connection))
    })
  })

  describe('get_spamd_headers', () => {
    it('returns a spamd protocol request', () => {
      fx.connection.transaction.mail_from = new Address('<matt@example.com>')
      fx.connection.transaction.uuid = 'THIS-IS-A-TEST-UUID'
      const headers = fx.plugin.get_spamd_headers(fx.connection, 'test_user')
      const expected_headers = [
        'HEADERS SPAMC/1.4',
        'User: test_user',
        '',
        'X-Envelope-From: matt@example.com',
        'X-Haraka-UUID: THIS-IS-A-TEST-UUID',
      ]
      assert.deepEqual(headers, expected_headers)
    })
  })

  describe('get_spamd_headers_relaying', () => {
    beforeEach(_set_up)

    it('returns a spamd protocol request when relaying', () => {
      fx.connection.transaction.mail_from = new Address('<matt@example.com>')
      fx.connection.transaction.uuid = 'THIS-IS-A-TEST-UUID'
      fx.connection.set('relaying', true)
      const headers = fx.plugin.get_spamd_headers(fx.connection, 'test_user')
      const expected_headers = [
        'HEADERS SPAMC/1.4',
        'User: test_user',
        '',
        'X-Envelope-From: matt@example.com',
        'X-Haraka-UUID: THIS-IS-A-TEST-UUID',
        'X-Haraka-Relaying123: true',
      ]
      assert.deepEqual(headers, expected_headers)
    })
  })

  describe('get_spamd_username', () => {
    beforeEach(_set_up)

    it('default', () => {
      assert.equal('default', fx.plugin.get_spamd_username(fx.connection))
    })

    it('set in txn.notes.spamd_user', () => {
      fx.connection.transaction.notes.spamd_user = 'txuser'
      assert.equal('txuser', fx.plugin.get_spamd_username(fx.connection))
    })

    it('set in cfg.main.spamd_user', () => {
      fx.plugin.cfg.main.spamd_user = 'cfguser'
      assert.equal('cfguser', fx.plugin.get_spamd_username(fx.connection))
    })

    it('set to first-recipient', () => {
      fx.plugin.cfg.main.spamd_user = 'first-recipient'
      fx.connection.transaction.rcpt_to = [new Address('<matt@example.com>')]
      assert.equal(
        'matt@example.com',
        fx.plugin.get_spamd_username(fx.connection),
      )
    })
  })

  describe('score_too_high', () => {
    beforeEach(_set_up)

    it('no threshhold is not too high', () => {
      assert.ok(!fx.plugin.score_too_high(fx.connection, { score: 5 }))
    })

    it('too high score is too high', () => {
      fx.plugin.cfg.main.reject_threshold = 5
      assert.equal(
        'spam score exceeded threshold',
        fx.plugin.score_too_high(fx.connection, { score: 6 }),
      )
    })

    it('ok score with relaying is ok', () => {
      fx.connection.relaying = true
      fx.plugin.cfg.main.relay_reject_threshold = 7
      assert.equal('', fx.plugin.score_too_high(fx.connection, { score: 6 }))
    })

    it('too high score with relaying is too high', () => {
      fx.connection.relaying = true
      fx.plugin.cfg.main.relay_reject_threshold = 7
      assert.equal(
        'spam score exceeded relay threshold',
        fx.plugin.score_too_high(fx.connection, { score: 8 }),
      )
    })
  })

  // Regression for haraka/message-stream#22.
  describe('socket error cleanup', () => {
    let server

    beforeEach(async () => {
      fx.plugin = makePlugin('spamassassin', { register: false })
      fx.plugin.register()
      fx.connection = makeConnection()
      fx.connection.init_transaction()
      const txn = fx.connection.transaction
      txn.mail_from = new Address('<m@example.com>')
      txn.rcpt_to = [new Address('<r@example.com>')]
      txn.uuid = 'TEST-UUID'
      txn.message_stream.add_line('Header: 1\r\n')
      txn.message_stream.add_line('\r\n')
      txn.message_stream.add_line('Body\r\n')
      await txn.message_stream.add_line_end()
    })

    afterEach((t, done) => {
      const s = server
      server = null
      if (s) s.close(done)
      else done()
    })

    it('spamassassin_data_post unpipes message_stream when spamd drops the connection', (t, done) => {
      // Fake spamd that accepts then immediately destroys.
      server = net.createServer((s) => s.destroy())
      server.listen(0, '127.0.0.1', () => {
        fx.plugin.cfg.main.spamd_socket = `127.0.0.1:${server.address().port}`
        fx.plugin.cfg.defer = {}

        fx.plugin.spamassassin_data_post(() => {
          // After plugin returns, a second pipe must succeed — proves
          // message_stream is no longer "currently piping".
          const dest = new PassThrough()
          dest.resume()
          assert.doesNotThrow(
            () => fx.connection.transaction.message_stream.pipe(dest),
            'message_stream must be free for re-pipe after socket error',
          )
          done()
        }, fx.connection)
      })
    })

    it(
      'continues when the client leaves during the connect',
      { timeout: 5000 },
      (t, done) => {
        server = net.createServer((s) => s.on('data', () => {}))
        server.listen(0, '127.0.0.1', () => {
          fx.plugin.cfg.main.spamd_socket = `127.0.0.1:${server.address().port}`
          fx.plugin.cfg.defer = {}
          fx.plugin.spamassassin_data_post((...args) => {
            assert.deepEqual(args, [])
            done()
          }, fx.connection)
          fx.connection.transaction = null
        })
      },
    )

    it('continues when spamd_socket is unparseable', (t, done) => {
      fx.plugin.cfg.main.spamd_socket = 'host:abc'
      fx.plugin.cfg.defer = {}
      fx.plugin.spamassassin_data_post((...args) => {
        assert.deepEqual(args, [])
        const r = fx.connection.transaction.results.get('spamassassin')
        assert.match(r.err.join(), /Invalid socket address/)
        done()
      }, fx.connection)
    })

    it('continues when spamd_user is all-recipients', (t, done) => {
      fx.plugin.cfg.main.spamd_user = 'all-recipients'
      fx.plugin.cfg.defer = {}
      fx.plugin.spamassassin_data_post((...args) => {
        assert.deepEqual(args, [])
        const r = fx.connection.transaction.results.get('spamassassin')
        assert.match(r.err.join(), /Unimplemented/)
        done()
      }, fx.connection)
    })

    it(
      'defers a scan that outlasts the hook timeout',
      { timeout: 5000 },
      (t, done) => {
        const sockets = []
        server = net.createServer({ allowHalfOpen: true }, (s) => {
          sockets.push(s)
          s.on('data', () => {})
        })
        server.listen(0, '127.0.0.1', () => {
          fx.plugin.cfg.main.spamd_socket = `127.0.0.1:${server.address().port}`
          fx.plugin.cfg.defer = { scan_timeout: true }
          fx.plugin.timeout = 1
          const started = Date.now()
          fx.plugin.spamassassin_data_post((...args) => {
            for (const s of sockets) s.destroy()
            assert.deepEqual(args, [DENYSOFT, 'spamd scan timeout'])
            assert.ok(Date.now() - started < 1000)
            done()
          }, fx.connection)
        })
      },
    )

    it('leaves a stream that is already piping alone', (t, done) => {
      server = net.createServer((s) => s.on('data', () => {}))
      server.listen(0, '127.0.0.1', () => {
        fx.plugin.cfg.main.spamd_socket = `127.0.0.1:${server.address().port}`
        fx.plugin.cfg.defer = {}
        const stream = fx.connection.transaction.message_stream
        let unpipes = 0
        stream.pipe = () => {
          throw new Error('Cannot pipe while currently piping')
        }
        stream.unpipe = () => unpipes++
        fx.plugin.spamassassin_data_post((...args) => {
          assert.deepEqual(args, [])
          assert.equal(unpipes, 0)
          const r = fx.connection.transaction.results.get('spamassassin')
          assert.match(r.err.join(), /currently piping/)
          done()
        }, fx.connection)
      })
    })

    it('next() is invoked only once even if error and close both fire', (t, done) => {
      server = net.createServer((s) => s.destroy())
      server.listen(0, '127.0.0.1', () => {
        fx.plugin.cfg.main.spamd_socket = `127.0.0.1:${server.address().port}`
        fx.plugin.cfg.defer = {}
        let calls = 0
        fx.plugin.spamassassin_data_post(() => {
          calls++
        }, fx.connection)
        setTimeout(() => {
          assert.equal(calls, 1, `next() called ${calls} times, expected 1`)
          done()
        }, 100)
      })
    })
  })

  describe('get_spamd_username all-recipients', () => {
    beforeEach(_set_up)

    it('is unimplemented (throws)', () => {
      fx.plugin.cfg.main.spamd_user = 'all-recipients'
      assert.throws(
        () => fx.plugin.get_spamd_username(fx.connection),
        /Unimplemented/,
      )
    })
  })

  describe('load_spamassassin_ini defaults', () => {
    beforeEach(_set_up)

    it('applies defaults and coerces numeric thresholds', () => {
      fx.plugin.register()
      const m = fx.plugin.cfg.main
      assert.equal(m.old_headers_action, 'rename')
      assert.equal(m.subject_prefix, '*** SPAM ***')
      assert.equal(m.max_size, 500000)
      assert.equal(typeof m.max_size, 'number')
    })
  })

  describe('should_skip branches', () => {
    beforeEach(_set_up)

    it('no transaction -> skip', () => {
      assert.equal(fx.plugin.should_skip({}), true)
    })

    it('skips authenticated when check.authenticated=false', () => {
      fx.plugin.cfg.check.authenticated = false
      fx.connection.notes.auth_user = 'bob'
      assert.equal(fx.plugin.should_skip(fx.connection), true)
      assert.ok(
        fx.connection.transaction.results.has(fx.plugin, 'skip', 'authed'),
      )
    })

    it('skips relay when check.relay=false', () => {
      fx.plugin.cfg.check.relay = false
      fx.connection.relaying = true
      assert.equal(fx.plugin.should_skip(fx.connection), true)
      assert.ok(
        fx.connection.transaction.results.has(fx.plugin, 'skip', 'relay'),
      )
    })

    it('skips private_ip when check.private_ip=false', () => {
      fx.plugin.cfg.check.private_ip = false
      fx.connection.remote.is_private = true
      assert.equal(fx.plugin.should_skip(fx.connection), true)
      assert.ok(
        fx.connection.transaction.results.has(fx.plugin, 'skip', 'private_ip'),
      )
    })
  })

  describe('header mutation', () => {
    beforeEach(_set_up)

    const saResponse = (over = {}) => ({
      flag: false,
      score: '1.0',
      reqd: '5.0',
      tests: 'NONE',
      headers: { Status: 'No, score=1.0 required=5.0', Flag: 'NO' },
      ...over,
    })

    it('fixup_old_headers: rename moves X-Spam-* to X-Old-*', () => {
      const txn = fx.connection.transaction
      txn.add_header('X-Spam-Status', 'old value')
      txn.notes.spamassassin = saResponse()
      fx.plugin.cfg = { main: { old_headers_action: 'rename' } }
      fx.plugin.fixup_old_headers(txn)
      assert.equal(txn.header.get('X-Spam-Status'), '')
      assert.match(txn.header.get('X-Old-Spam-Status'), /old value/)
    })

    it('fixup_old_headers: drop removes X-Spam-* headers', () => {
      const txn = fx.connection.transaction
      txn.add_header('X-Spam-Status', 'gone')
      txn.notes.spamassassin = saResponse()
      fx.plugin.cfg = { main: { old_headers_action: 'drop' } }
      fx.plugin.fixup_old_headers(txn)
      assert.equal(txn.header.get('X-Spam-Status'), '')
    })

    it('fixup_old_headers: keep leaves headers untouched', () => {
      const txn = fx.connection.transaction
      txn.add_header('X-Spam-Status', 'kept')
      txn.notes.spamassassin = saResponse()
      fx.plugin.cfg = { main: { old_headers_action: 'keep' } }
      fx.plugin.fixup_old_headers(txn)
      assert.match(txn.header.get('X-Spam-Status'), /kept/)
    })

    it('do_header_updates: adds Precedence junk when flagged', () => {
      fx.plugin.cfg = { main: { add_headers: false } }
      fx.plugin.do_header_updates(fx.connection, saResponse({ flag: true }))
      assert.match(fx.connection.transaction.header.get('Precedence'), /junk/)
    })

    it('do_header_updates: legacy Status rewrites score= to hits=', () => {
      fx.plugin.cfg = { main: { add_headers: true } }
      fx.plugin.do_header_updates(
        fx.connection,
        saResponse({ headers: { Status: 'No, score=1.0 required=5.0' } }),
      )
      assert.match(
        fx.connection.transaction.header.get('X-Spam-Status'),
        /hits=1\.0/,
      )
    })

    it('munge_subject: prefixes when score exceeds threshold', () => {
      const txn = fx.connection.transaction
      txn.add_header('Subject', 'hello there')
      fx.plugin.cfg = {
        main: { munge_subject_threshold: 5, subject_prefix: '*** SPAM ***' },
      }
      fx.plugin.munge_subject(fx.connection, 6)
      assert.equal(txn.header.get('Subject'), '*** SPAM *** hello there')
    })

    it('munge_subject: no double-munge', () => {
      const txn = fx.connection.transaction
      txn.add_header('Subject', '*** SPAM *** hello')
      fx.plugin.cfg = {
        main: { munge_subject_threshold: 5, subject_prefix: '*** SPAM ***' },
      }
      fx.plugin.munge_subject(fx.connection, 9)
      assert.equal(txn.header.get('Subject'), '*** SPAM *** hello')
    })

    it('munge_subject: below threshold leaves subject', () => {
      const txn = fx.connection.transaction
      txn.add_header('Subject', 'innocent')
      fx.plugin.cfg = { main: { munge_subject_threshold: 5 } }
      fx.plugin.munge_subject(fx.connection, 1)
      assert.equal(txn.header.get('Subject'), 'innocent')
    })

    it('log_results records score/required/tests', () => {
      fx.plugin.cfg = { main: { reject_threshold: 5 } }
      fx.plugin.log_results(
        fx.connection,
        saResponse({
          flag: true,
          score: '8.5',
          reqd: '5.0',
          tests: 'BAYES_99',
        }),
      )
      const r = fx.connection.transaction.results.get(fx.plugin)
      assert.equal(r.score, 8.5)
      assert.equal(r.required, 5)
      assert.equal(r.tests, 'BAYES_99')
    })
  })

  describe('spamassassin_data_post (full spamd exchange)', () => {
    let server

    const startSpamd = (payload, cb) => {
      server = net.createServer((s) => {
        s.on('data', () => {})
        s.on('end', () => s.end(payload))
      })
      server.listen(0, '127.0.0.1', () => cb(server.address().port))
    }

    const primeTxn = async () => {
      fx.plugin = makePlugin('spamassassin', { register: false })
      fx.plugin.register()
      fx.connection = makeConnection()
      fx.connection.init_transaction()
      const txn = fx.connection.transaction
      txn.mail_from = new Address('<m@example.com>')
      txn.rcpt_to = [new Address('<r@example.com>')]
      txn.uuid = 'TEST-UUID'
      txn.add_header('Subject', 'cheap pills')
      txn.message_stream.add_line('Subject: cheap pills\r\n')
      txn.message_stream.add_line('\r\n')
      txn.message_stream.add_line('buy now\r\n')
      await txn.message_stream.add_line_end()
    }

    afterEach((t, done) => {
      if (server) return server.close(done)
      done()
    })

    it('parses a spam verdict and DENYs over threshold', (t, done) => {
      primeTxn().then(() => {
        const resp =
          'SPAMD/1.1 0 EX_OK\r\n' +
          'Spam: True ; 12.3 / 5.0\r\n' +
          '\r\n' +
          'X-Spam-Status: Yes, score=12.3 required=5.0 ' +
          'tests=BAYES_99,HTML_MESSAGE autolearn=no\r\n' +
          'X-Spam-Flag: YES\r\n'
        startSpamd(resp, (port) => {
          fx.plugin.cfg.main.spamd_socket = `127.0.0.1:${port}`
          fx.plugin.cfg.main.reject_threshold = 5
          fx.plugin.cfg.defer = {}
          fx.plugin.spamassassin_data_post((code) => {
            assert.equal(code, DENY)
            const sa = fx.connection.transaction.notes.spamassassin
            assert.equal(sa.flag, true)
            assert.equal(sa.score, '12.3')
            assert.equal(sa.tests, 'BAYES_99,HTML_MESSAGE')
            done()
          }, fx.connection)
        })
      })
    })

    it('passes a clean message under threshold', (t, done) => {
      primeTxn().then(() => {
        const resp =
          'SPAMD/1.1 0 EX_OK\r\n' +
          'Spam: False ; 0.1 / 5.0\r\n' +
          '\r\n' +
          'X-Spam-Status: No, score=0.1 required=5.0\r\n'
        startSpamd(resp, (port) => {
          fx.plugin.cfg.main.spamd_socket = `127.0.0.1:${port}`
          fx.plugin.cfg.main.reject_threshold = 5
          fx.plugin.cfg.defer = {}
          fx.plugin.spamassassin_data_post((code) => {
            assert.equal(code, undefined)
            assert.equal(
              fx.connection.transaction.notes.spamassassin.flag,
              false,
            )
            done()
          }, fx.connection)
        })
      })
    })
  })
})

describe('parse_spamassassin', () => {
  beforeEach(() => {
    fx.plugin = makePlugin('spamassassin', { register: false })
    fx.plugin.load_spamassassin_ini()
  })

  it('parses flag, score, required, and tests', () => {
    const r = fx.plugin.parse_spamassassin(
      'SPAMD/1.1 0 EX_OK\r\n' +
        'Spam: True ; 12.3 / 5.0\r\n' +
        '\r\n' +
        'X-Spam-Status: Yes, score=12.3 required=5.0 ' +
        'tests=BAYES_99,HTML_MESSAGE autolearn=no\r\n',
    )
    assert.equal(r.flag, true)
    assert.equal(r.score, '12.3')
    assert.equal(r.reqd, '5.0')
    assert.equal(r.tests, 'BAYES_99,HTML_MESSAGE')
  })

  it('parses a ham verdict', () => {
    const r = fx.plugin.parse_spamassassin(
      'SPAMD/1.1 0 EX_OK\r\nSpam: False ; 0.1 / 5.0\r\n\r\n',
    )
    assert.equal(r.flag, false)
    assert.equal(r.score, '0.1')
  })

  it('prefers the Tests header for the tests list', () => {
    const r = fx.plugin.parse_spamassassin(
      'SPAMD/1.1 0 EX_OK\r\n' +
        'Spam: True ; 9.0 / 5.0\r\n' +
        '\r\n' +
        'X-Spam-Tests: A, B, C\r\n',
    )
    assert.equal(r.tests, 'A,B,C')
  })
})

describe('handle_spamassassin', () => {
  beforeEach(() => {
    fx.plugin = makePlugin('spamassassin', { register: false })
    fx.plugin.load_spamassassin_ini()
    fx.connection = makeConnection({ withTxn: true })
  })

  it('DENYs when the score exceeds reject_threshold', () => {
    fx.plugin.cfg.main.reject_threshold = 5
    const r = fx.plugin.parse_spamassassin(
      'SPAMD/1.1 0 EX_OK\r\nSpam: True ; 12.3 / 5.0\r\n\r\n',
    )
    const [code] = fx.plugin.handle_spamassassin(fx.connection, r)
    assert.equal(code, DENY)
    assert.equal(fx.connection.transaction.notes.spamassassin.flag, true)
  })

  it('accepts under threshold and records the result', () => {
    fx.plugin.cfg.main.reject_threshold = 5
    const r = fx.plugin.parse_spamassassin(
      'SPAMD/1.1 0 EX_OK\r\nSpam: False ; 0.1 / 5.0\r\n\r\n',
    )
    const args = fx.plugin.handle_spamassassin(fx.connection, r)
    assert.deepEqual(args, [])
    assert.equal(fx.connection.transaction.notes.spamassassin.flag, false)
  })
})
