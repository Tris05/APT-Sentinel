import { blocklistCounts, saveBlocklists } from "./blocklists"
import { fetchAndCompileGithubSigmaRules, pullLiveThreatIntel } from "./feeds"
import { appendSyncLog, readStore, updateStore } from "./store"

const MAX_INDICATORS = 6000

/** Feeds that publish a full snapshot, so anything missing from the latest pull is stale. */
const SNAPSHOT_SOURCES = new Set(["CISA-KEV", "FeodoTracker", "CIRCL", "Botvrij", "OpenPhish"])

export async function runGithubSync(input: { repo?: string; directory?: string; limit?: number; actor: string }) {
  try {
    const snapshot = await readStore()
    const known = new Map(Object.entries(snapshot.sigmaSkips))
    for (const rule of snapshot.rules) {
      if (rule.sourceRef && rule.sourceSha) known.set(rule.sourceRef, rule.sourceSha)
    }
    const sync = await fetchAndCompileGithubSigmaRules({
      repo: input.repo?.trim() || snapshot.autoSync.repo,
      directory: input.directory?.trim() ?? snapshot.autoSync.directory,
      limit: input.limit ?? snapshot.autoSync.limit,
      known,
    })

    return await updateStore((store) => {
      let addedCount = 0
      let updatedCount = 0
      for (const incoming of sync.rules) {
        const idx = store.rules.findIndex((r) => r.id === incoming.id)
        if (idx < 0) {
          store.rules.unshift(incoming)
          addedCount++
          continue
        }
        // Keep what analysts decided about the rule; only its content comes from upstream.
        const { status, confidenceModifier, createdAt } = store.rules[idx]
        store.rules[idx] = { ...incoming, status, confidenceModifier, createdAt }
        updatedCount++
      }
      for (const skip of sync.skipped) store.sigmaSkips[skip.sourceRef] = skip.sha
      store.lastGithubSyncAt = new Date().toISOString()

      const upToDate = sync.fetchedCount === 0
      const notes = [
        sync.skipped.length > 0 && `${sync.skipped.length} not supported`,
        sync.errors.length > 0 && `${sync.errors.length} failed to download`,
        sync.remaining > 0 && `${sync.remaining} left for the next sync`,
      ].filter(Boolean)
      appendSyncLog(store, {
        category: "github-sync",
        message: upToDate
          ? `GitHub Sync (${sync.repo}/${sync.directory}): all ${sync.totalFiles} rule file(s) are already up to date.`
          : `GitHub Sync (${sync.repo}/${sync.directory}): fetched ${sync.fetchedCount} Sigma file(s), added ${addedCount}, updated ${updatedCount}${notes.length > 0 ? ` (${notes.join(", ")})` : ""}.`,
        status: sync.errors.length > 0 ? "warning" : "success",
        actor: input.actor,
      })

      return {
        repo: sync.repo,
        directory: sync.directory,
        totalFiles: sync.totalFiles,
        fetchedCount: sync.fetchedCount,
        remaining: sync.remaining,
        addedCount,
        updatedCount,
        skipped: sync.skipped,
        errors: sync.errors,
        syncedAt: store.lastGithubSyncAt,
      }
    })
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err)
    await updateStore((store) => {
      appendSyncLog(store, {
        category: "github-sync",
        message: `GitHub Sigma sync failed: ${message}`,
        status: "error",
        actor: input.actor,
      })
    })
    throw err
  }
}

export async function runIntelPull(actor: string) {
  const { intelFeeds, intelVersions } = await readStore()
  const pull = await pullLiveThreatIntel(intelFeeds, intelVersions)
  const replaced = new Set(pull.sourcesSucceeded.filter((source) => !pull.unchanged.includes(source)))

  return updateStore(async (store) => {
    const existingIds = new Set(store.intelIndicators.map((i) => i.id))
    const incoming = [...new Map(pull.indicators.map((i) => [i.id, i])).values()]
    const incomingIds = new Set(incoming.map((i) => i.id))
    const addedCount = incoming.filter((i) => !existingIds.has(i.id)).length
    const kept = store.intelIndicators.filter(
      (i) => !incomingIds.has(i.id) && !(SNAPSHOT_SOURCES.has(i.source) && replaced.has(i.source)),
    )
    store.intelIndicators = [...incoming, ...kept].slice(0, MAX_INDICATORS)

    let listed = 0
    if (pull.blocklists.length > 0) {
      await saveBlocklists((file) => {
        for (const list of pull.blocklists) file[list.source] = list
      })
      const counts = blocklistCounts(Object.fromEntries(pull.blocklists.map((list) => [list.source, list])))
      listed = Object.values(counts).reduce((sum, count) => sum + count, 0)
    }
    store.intelVersions = { ...store.intelVersions, ...pull.versions }

    const succeeded = pull.sourcesSucceeded.length > 0
    if (succeeded) store.lastIntelPullAt = new Date().toISOString()
    const notes = [
      listed > 0 && `${listed.toLocaleString("en-US")} blocklist entries`,
      pull.unchanged.length > 0 && `no change in ${pull.unchanged.join(", ")}`,
    ].filter(Boolean)
    appendSyncLog(store, {
      category: "intel-pull",
      message: `Threat Intel Pull [${pull.sourcesSucceeded.join(", ") || "none"}]: retrieved ${incoming.length} indicator(s), ${addedCount} new${
        notes.length > 0 ? `; ${notes.join("; ")}` : ""
      }${pull.errors.length > 0 ? `; errors: ${pull.errors.join(" | ")}` : ""}.`,
      status: !succeeded ? "error" : pull.errors.length > 0 ? "warning" : "success",
      actor,
    })

    return {
      sourcesSucceeded: pull.sourcesSucceeded,
      errors: pull.errors,
      totalRetrieved: incoming.length,
      blocklistEntries: listed,
      addedCount,
      pulledAt: store.lastIntelPullAt,
    }
  })
}
