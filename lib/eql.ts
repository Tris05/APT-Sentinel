/**
 * Parser for the EQL/KQL subset APT Sentinel supports.
 *
 * Everything that needs to understand a query (the detection engine, the
 * validator, and the Elastic -> Sigma compiler) works from the syntax tree
 * produced here, so they cannot disagree about precedence, grouping or quoting.
 */

export type CompareOp = "==" | "!=" | ":" | ">" | "<" | ">=" | "<="

export type Literal =
  | { kind: "string"; value: string }
  | { kind: "number"; value: number }
  | { kind: "boolean"; value: boolean }
  | { kind: "null" }
  | { kind: "field"; name: string }

export type Expr =
  | { type: "and"; items: Expr[] }
  | { type: "or"; items: Expr[] }
  | { type: "not"; item: Expr }
  | { type: "compare"; field: string; op: CompareOp; value: Literal; text: string }
  | { type: "list"; field: string; op: "in" | ":"; negated: boolean; values: Literal[]; text: string }
  | { type: "regex"; field: string; patterns: string[]; text: string }
  | { type: "cidr"; field: string; ranges: string[]; text: string }
  | { type: "constant"; value: boolean; text: string }
  /** A nested `category where ...`, as in `process where a or registry where b`. */
  | { type: "scoped"; category: string; item: Expr }

export interface EventQuery {
  type: "event"
  category: string
  /** False when the query is a bare filter with no `category where` header. */
  explicitCategory: boolean
  where: Expr
}

export interface SequenceStage {
  query: EventQuery
  by: string[]
}

export interface SequenceQuery {
  type: "sequence"
  by: string[]
  maxspanMs?: number
  stages: SequenceStage[]
}

export type Query = EventQuery | SequenceQuery

export class EqlSyntaxError extends Error {
  constructor(
    message: string,
    readonly position: number,
  ) {
    super(message)
    this.name = "EqlSyntaxError"
  }
}

type TokenType = "word" | "string" | "number" | "regex" | "op" | "punct" | "arrow" | "end"

interface Token {
  type: TokenType
  value: string
  start: number
  end: number
}

const DURATION_MS: Record<string, number> = {
  ms: 1,
  s: 1000,
  m: 60_000,
  h: 3_600_000,
  d: 86_400_000,
}

const WORD = /[A-Za-z_@][\w@]*(?:[.-][A-Za-z_@][\w@]*)*[~]?/y
const NUMBER = /-?\d+(?:\.\d+)?/y

export function stripKqlPrefix(query: string): string {
  return query.replace(/^\s*kql\s+/i, "").trim()
}

function tokenize(source: string): Token[] {
  const tokens: Token[] = []
  let i = 0

  while (i < source.length) {
    const ch = source[i]
    if (/\s/.test(ch)) {
      i++
      continue
    }

    if (ch === '"' || ch === "'") {
      const start = i
      let value = ""
      i++
      while (i < source.length && source[i] !== ch) {
        // Only `\\` and an escaped quote are escapes. Any other backslash is
        // literal, because analysts paste raw Windows paths into queries.
        if (source[i] === "\\" && (source[i + 1] === "\\" || source[i + 1] === ch)) {
          value += source[i + 1]
          i += 2
        } else {
          value += source[i]
          i++
        }
      }
      if (i >= source.length) {
        throw new EqlSyntaxError(
          `Unterminated string literal starting at position ${start + 1}. A value ending in a backslash must be written with "\\\\".`,
          start,
        )
      }
      i++
      tokens.push({ type: "string", value, start, end: i })
      continue
    }

    const previous = tokens[tokens.length - 1]
    if (ch === "/" && previous && (previous.value === ":" || previous.value === "==")) {
      const start = i
      let value = ""
      i++
      while (i < source.length && source[i] !== "/") {
        if (source[i] === "\\" && source[i + 1] === "/") {
          value += "/"
          i += 2
        } else {
          value += source[i]
          i++
        }
      }
      if (i >= source.length) {
        throw new EqlSyntaxError(`Unterminated regular expression starting at position ${start + 1}.`, start)
      }
      i++
      tokens.push({ type: "regex", value, start, end: i })
      continue
    }

    if (source.startsWith("->", i)) {
      tokens.push({ type: "arrow", value: "->", start: i, end: i + 2 })
      i += 2
      continue
    }

    const two = source.slice(i, i + 2)
    if (two === "==" || two === "!=" || two === ">=" || two === "<=") {
      tokens.push({ type: "op", value: two, start: i, end: i + 2 })
      i += 2
      continue
    }
    if (ch === ":" || ch === ">" || ch === "<") {
      tokens.push({ type: "op", value: ch, start: i, end: i + 1 })
      i++
      continue
    }
    if (ch === "=") {
      throw new EqlSyntaxError(`Use "==" for equality (position ${i + 1}).`, i)
    }
    if ("()[],".includes(ch)) {
      tokens.push({ type: "punct", value: ch, start: i, end: i + 1 })
      i++
      continue
    }

    NUMBER.lastIndex = i
    const number = NUMBER.exec(source)
    if (number) {
      const end = i + number[0].length
      tokens.push({ type: "number", value: number[0], start: i, end })
      i = end
      continue
    }

    WORD.lastIndex = i
    const word = WORD.exec(source)
    if (word) {
      const end = i + word[0].length
      tokens.push({ type: "word", value: word[0], start: i, end })
      i = end
      continue
    }

    if (ch === "|") {
      throw new EqlSyntaxError("Pipes and aggregations are not supported.", i)
    }
    throw new EqlSyntaxError(`Unexpected character "${ch}" at position ${i + 1}.`, i)
  }

  tokens.push({ type: "end", value: "", start: source.length, end: source.length })
  return tokens
}

const RESERVED = new Set(["and", "or", "not", "in", "where"])
const MAX_DEPTH = 100

class Parser {
  private pos = 0
  private depth = 0

  constructor(
    private readonly source: string,
    private readonly tokens: Token[],
  ) {}

  parse(): Query {
    const query = this.isWord("sequence") ? this.parseSequence() : this.parseEvent()
    const trailing = this.peek()
    if (trailing.type !== "end") {
      if (trailing.value === ")") {
        throw new EqlSyntaxError("Unmatched closing parenthesis ')' in query.", trailing.start)
      }
      throw this.unexpected(trailing, "the end of the query")
    }
    return query
  }

  private peek(offset = 0): Token {
    return this.tokens[Math.min(this.pos + offset, this.tokens.length - 1)]
  }

  private next(): Token {
    const token = this.peek()
    if (token.type !== "end") this.pos++
    return token
  }

  private isWord(value: string, offset = 0): boolean {
    const token = this.peek(offset)
    return token.type === "word" && token.value.toLowerCase() === value
  }

  private isPunct(value: string): boolean {
    const token = this.peek()
    return token.type === "punct" && token.value === value
  }

  private unexpected(token: Token, expected: string): EqlSyntaxError {
    const found = token.type === "end" ? "the query ended" : `found "${token.value}" at position ${token.start + 1}`
    return new EqlSyntaxError(`Expected ${expected}, but ${found}.`, token.start)
  }

  private expectPunct(value: string): Token {
    if (!this.isPunct(value)) {
      if (value === ")" && this.peek().type === "end") {
        throw new EqlSyntaxError("Unclosed opening parenthesis '(' in query.", this.peek().start)
      }
      throw this.unexpected(this.peek(), `"${value}"`)
    }
    return this.next()
  }

  private parseEvent(): EventQuery {
    if (this.peek().type === "word" && this.isWord("where", 1)) {
      const category = this.next().value.toLowerCase()
      this.next()
      return { type: "event", category, explicitCategory: true, where: this.parseOr() }
    }
    return { type: "event", category: "any", explicitCategory: false, where: this.parseOr() }
  }

  private parseFieldList(): string[] {
    const fields: string[] = []
    do {
      if (fields.length > 0) this.next()
      const token = this.next()
      if (token.type !== "word") throw this.unexpected(token, 'a field name after "by"')
      fields.push(token.value)
    } while (this.isPunct(","))
    return fields
  }

  private parseSequence(): SequenceQuery {
    this.next()
    let by: string[] = []
    let maxspanMs: number | undefined

    for (;;) {
      if (this.isWord("by")) {
        this.next()
        by = this.parseFieldList()
      } else if (this.isWord("with") && this.isWord("maxspan", 1)) {
        this.pos += 2
        // `maxspan=5m`: the tokenizer rejects a lone "=", so parseQuery rewrites it to ":".
        const op = this.next()
        if (op.value !== ":") throw this.unexpected(op, '"=" after maxspan')
        const amount = this.next()
        const unit = this.next()
        const factor = DURATION_MS[unit.value.toLowerCase()]
        if (amount.type !== "number" || !factor) {
          throw this.unexpected(amount, "a duration such as 5m")
        }
        maxspanMs = Number(amount.value) * factor
      } else {
        break
      }
    }

    const stages: SequenceStage[] = []
    for (;;) {
      if (stages.length > 0 && this.peek().type === "arrow") this.next()
      if (!this.isPunct("[")) break
      this.next()
      const query = this.parseEvent()
      this.expectPunct("]")
      let stageBy: string[] = []
      if (this.isWord("by")) {
        this.next()
        stageBy = this.parseFieldList()
      }
      stages.push({ query, by: stageBy })
    }

    if (this.isWord("until")) {
      throw new EqlSyntaxError('Sequence "until" clauses are not supported.', this.peek().start)
    }
    if (stages.length === 0) throw this.unexpected(this.peek(), "a sequence stage in [brackets]")
    return { type: "sequence", by, maxspanMs, stages }
  }

  private parseOr(): Expr {
    const items = [this.parseAnd()]
    while (this.isWord("or")) {
      this.next()
      if (this.peek().type === "word" && this.isWord("where", 1)) {
        const category = this.next().value.toLowerCase()
        this.next()
        items.push({ type: "scoped", category, item: this.parseAnd() })
      } else {
        items.push(this.parseAnd())
      }
    }
    return items.length === 1 ? items[0] : { type: "or", items }
  }

  private parseAnd(): Expr {
    const items = [this.parseNot()]
    while (this.isWord("and")) {
      this.next()
      items.push(this.parseNot())
    }
    return items.length === 1 ? items[0] : { type: "and", items }
  }

  private parseNot(): Expr {
    if (++this.depth > MAX_DEPTH) {
      throw new EqlSyntaxError("Query is nested too deeply.", this.peek().start)
    }
    try {
      if (this.isWord("not")) {
        this.next()
        return { type: "not", item: this.parseNot() }
      }
      if (this.isPunct("(")) {
        this.next()
        const inner = this.parseOr()
        this.expectPunct(")")
        return inner
      }
      return this.parsePredicate()
    } finally {
      this.depth--
    }
  }

  private textFrom(start: Token): string {
    return this.source.slice(start.start, this.tokens[this.pos - 1].end).replace(/\s+/g, " ")
  }

  private parsePredicate(): Expr {
    const start = this.peek()
    if (start.type !== "word" || RESERVED.has(start.value.toLowerCase())) {
      throw this.unexpected(start, "a field name")
    }

    const lower = start.value.toLowerCase()
    if (lower === "true" || lower === "false") {
      this.next()
      return { type: "constant", value: lower === "true", text: lower }
    }

    if (lower.replace(/~$/, "") === "cidrmatch") {
      this.next()
      this.expectPunct("(")
      const field = this.next()
      if (field.type !== "word") throw this.unexpected(field, "a field name")
      const ranges: string[] = []
      while (this.isPunct(",")) {
        this.next()
        const range = this.next()
        if (range.type !== "string") throw this.unexpected(range, "a quoted CIDR range")
        if (!parseCidr(range.value)) {
          throw new EqlSyntaxError(`"${range.value}" is not a valid CIDR range.`, range.start)
        }
        ranges.push(range.value)
      }
      if (ranges.length === 0) throw this.unexpected(this.peek(), "a CIDR range")
      this.expectPunct(")")
      return { type: "cidr", field: field.value, ranges, text: this.textFrom(start) }
    }

    const field = this.next().value

    if (this.isWord("regex") || this.isWord("regex~")) {
      this.next()
      const patterns: string[] = []
      if (this.isPunct("(")) {
        for (const literal of this.parseValueList()) {
          if (literal.kind !== "string") throw this.unexpected(start, "quoted regular expressions")
          patterns.push(literal.value)
        }
      } else {
        const token = this.next()
        if (token.type !== "string") throw this.unexpected(token, "a quoted regular expression")
        patterns.push(token.value)
      }
      patterns.forEach((pattern) => this.checkRegex(pattern, start))
      return { type: "regex", field, patterns, text: this.textFrom(start) }
    }

    let negated = false
    if (this.isWord("not") && (this.isWord("in", 1) || this.isWord("in~", 1))) {
      this.next()
      negated = true
    }
    if (this.isWord("in") || this.isWord("in~")) {
      this.next()
      const values = this.parseValueList()
      return { type: "list", field, op: "in", negated, values, text: this.textFrom(start) }
    }

    const op = this.next()
    if (op.type !== "op") {
      throw this.unexpected(op, `a comparison operator (==, !=, :, in, >, <) after "${field}"`)
    }

    if (op.value === ":" && this.isPunct("(")) {
      const values = this.parseValueList()
      return { type: "list", field, op: ":", negated: false, values, text: this.textFrom(start) }
    }

    if (this.peek().type === "regex") {
      const pattern = this.next().value
      this.checkRegex(pattern, start)
      return { type: "regex", field, patterns: [pattern], text: this.textFrom(start) }
    }

    const value = this.parseLiteral()
    if ((op.value === ">" || op.value === "<" || op.value === ">=" || op.value === "<=") &&
      value.kind !== "number" && value.kind !== "field") {
      throw this.unexpected(this.tokens[this.pos - 1], "a number or a field name")
    }
    return { type: "compare", field, op: op.value as CompareOp, value, text: this.textFrom(start) }
  }

  private checkRegex(pattern: string, at: Token) {
    try {
      new RegExp(pattern)
    } catch {
      throw new EqlSyntaxError(`Invalid regular expression "${pattern}".`, at.start)
    }
  }

  private parseValueList(): Literal[] {
    this.expectPunct("(")
    const values = [this.parseLiteral()]
    while (this.isPunct(",")) {
      this.next()
      values.push(this.parseLiteral())
    }
    this.expectPunct(")")
    return values
  }

  private parseLiteral(): Literal {
    const token = this.next()
    if (token.type === "string") return { kind: "string", value: token.value }
    if (token.type === "number") return { kind: "number", value: Number(token.value) }
    if (token.type === "word" && !RESERVED.has(token.value.toLowerCase())) {
      const lower = token.value.toLowerCase()
      if (lower === "true" || lower === "false") return { kind: "boolean", value: lower === "true" }
      if (lower === "null") return { kind: "null" }
      return { kind: "field", name: token.value }
    }
    throw this.unexpected(token, "a value")
  }
}

export function parseQuery(query: string): Query {
  const source = stripKqlPrefix(query).replace(/\bmaxspan\s*=/gi, "maxspan:")
  if (!source) throw new EqlSyntaxError("Query cannot be empty.", 0)
  return new Parser(source, tokenize(source)).parse()
}

/** The individual conditions in a query, as written. */
export function collectClauses(query: Query): string[] {
  const out: string[] = []
  const walk = (expr: Expr, negated: boolean) => {
    if (expr.type === "and" || expr.type === "or") expr.items.forEach((item) => walk(item, negated))
    else if (expr.type === "not") walk(expr.item, !negated)
    else if (expr.type === "scoped") walk(expr.item, negated)
    else out.push(negated ? `not ${expr.text}` : expr.text)
  }
  if (query.type === "sequence") query.stages.forEach((stage) => walk(stage.query.where, false))
  else walk(query.where, false)
  return out
}

export interface CidrRange {
  bits: number
  value: bigint
  width: 32 | 128
}

function parseIp(ip: string): { value: bigint; width: 32 | 128 } | null {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) {
    const parts = ip.split(".").map(Number)
    if (parts.some((p) => p > 255)) return null
    return { value: parts.reduce((acc, p) => (acc << 8n) | BigInt(p), 0n), width: 32 }
  }
  if (!ip.includes(":")) return null
  const mapped = ip.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i)
  if (mapped) return parseIp(mapped[1])

  const halves = ip.split("::")
  if (halves.length > 2) return null
  const head = halves[0] ? halves[0].split(":") : []
  const tail = halves.length === 2 && halves[1] ? halves[1].split(":") : []
  const missing = 8 - head.length - tail.length
  if (halves.length === 2 ? missing < 1 : missing !== 0) return null
  const groups = [...head, ...Array<string>(halves.length === 2 ? missing : 0).fill("0"), ...tail]
  if (groups.some((g) => !/^[0-9a-f]{1,4}$/i.test(g))) return null
  return { value: groups.reduce((acc, g) => (acc << 16n) | BigInt(parseInt(g, 16)), 0n), width: 128 }
}

export function parseCidr(range: string): CidrRange | null {
  const [address, prefix] = range.split("/")
  const ip = parseIp(address)
  if (!ip) return null
  const bits = prefix === undefined ? ip.width : Number(prefix)
  if (!Number.isInteger(bits) || bits < 0 || bits > ip.width) return null
  return { bits, value: ip.value, width: ip.width }
}

export function ipInCidr(ip: string, range: string): boolean {
  const cidr = parseCidr(range)
  const address = parseIp(ip)
  if (!cidr || !address || cidr.width !== address.width) return false
  const shift = BigInt(cidr.width - cidr.bits)
  return address.value >> shift === cidr.value >> shift
}

const PRIVATE_RANGES = [
  "10.0.0.0/8",
  "172.16.0.0/12",
  "192.168.0.0/16",
  "127.0.0.0/8",
  "169.254.0.0/16",
  "::1/128",
  "fc00::/7",
  "fe80::/10",
]

export function isPrivateIp(ip: string): boolean {
  return PRIVATE_RANGES.some((range) => ipInCidr(ip, range))
}
