// Text that comes from another browser, before it goes on screen (as text only).

// No control characters, no direction overrides, nothing invisible, and no towers of
// combining marks over the neighbouring lines. One message is one line: a line break,
// or a run of spaces long enough to wrap, could draw a second line that looks like
// someone else's message (style.css also indents the lines that do wrap).
const INVISIBLE = /[\p{Cc}\p{Cf}\u034f\u115f\u1160\u2800\u3164\uffa0\u{e0000}-\u{e0fff}]/gu;
export const cleanText = (value) => value.replace(/[\s\u0085]+/g, " ").replace(INVISIBLE, "")
  .replace(/[\s\p{Zs}]+/gu, " ").replace(/(\p{M}{3})\p{M}+/gu, "$1");

const NICK_MAX = 20;
// Names also lose what Unicode says is drawn as nothing (variation selectors and
// others), which messages keep because emoji use them.
export const cleanNick = (value) => (typeof value === "string"
  ? [...cleanText(value.slice(0, 200).replace(/\p{Default_Ignorable_Code_Point}/gu, "")).trim()].slice(0, NICK_MAX).join("").trim() : "");

// Two members with the same name would be a way to pass for one of them.
export function uniqueNick(value, others) {
  const nick = cleanNick(value) || "anônimo";
  const fold = (s) => s.normalize("NFKC").toLowerCase().replace(/\s/g, "");
  const taken = new Set([...others].map(fold));
  let name = nick;
  for (let i = 2; taken.has(fold(name)); i++) name = `${nick} (${i})`;
  return name;
}
