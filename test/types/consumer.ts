import * as sa from 'haraka-plugin-spamassassin'

const reply: Promise<string> = sa.scan.call({ cfg: { main: {} } }, {}, [
  'HEADERS SPAMC/1.4',
])
const parsed = sa.parse_spamassassin('SPAMD/1.1 0 EX_OK')

const hooks: Array<(...args: any[]) => unknown> = [
  sa.register,
  sa.spamassassin_data_post,
  sa.handle_spamassassin,
]

// @ts-expect-error headers is a string array
sa.scan({}, 'HEADERS')

export { reply, parsed, hooks }
