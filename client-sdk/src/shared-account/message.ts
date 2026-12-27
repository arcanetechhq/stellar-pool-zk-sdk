/** Text form of requests, invitations and accounts, for files and messages. Every bigint becomes `"123n"`.
 *  Reading checks nothing else: each function of this module checks the numbers it takes. */
const NUMBER = /^(0|[1-9][0-9]{0,77})n$/;

export const toMessage = (value: unknown): string =>
  JSON.stringify(value, (_, v: unknown) =>
    typeof v === "bigint" ? `${v}n` : v,
  );

export const fromMessage = <T>(text: string): T =>
  JSON.parse(text, (_, v: unknown) =>
    typeof v === "string" && NUMBER.test(v) ? BigInt(v.slice(0, -1)) : v,
  ) as T;
