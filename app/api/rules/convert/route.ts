import { NextResponse } from "next/server"
import { requireApiSession } from "@/lib/auth-server"
import { compileElkToSigma, compileSigmaToElk } from "@/lib/sigma-converter"

export async function POST(request: Request) {
  const auth = await requireApiSession()
  if (auth.errorResponse) return auth.errorResponse

  try {
    const body = (await request.json()) as {
      direction?: "sigma-to-elk" | "elk-to-sigma"
      input?: string
      title?: string
      aptId?: string
      phaseId?: string
    }

    const input = (body.input || "").trim()
    if (!input) {
      return NextResponse.json({ error: "Input rule text is required." }, { status: 400 })
    }

    const result =
      body.direction === "elk-to-sigma"
        ? compileElkToSigma(input, {
            title: body.title,
            aptId: body.aptId,
            phaseId: body.phaseId,
          })
        : compileSigmaToElk(input)

    if (!result.success) {
      return NextResponse.json(
        {
          error: result.errors.join(" ") || "Rule conversion failed.",
          errors: result.errors,
          warnings: result.warnings,
          output: result.output,
        },
        { status: 422 },
      )
    }

    return NextResponse.json(result)
  } catch {
    return NextResponse.json({ error: "Invalid conversion request." }, { status: 400 })
  }
}
