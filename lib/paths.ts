import path from "node:path"

/** Where the app keeps its data. Everything in here is private and ignored by git. */
export const DATA_DIR = process.env.SENTINEL_DATA_DIR || path.join(process.cwd(), "data")
