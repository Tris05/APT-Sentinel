import type { TelemetryEvent } from "../lib/types"

// Test-only event fixture for the detection engine checks; never used by the app or ingestion API.
export const testTelemetryEvents: TelemetryEvent[] = [
  {
    id: "test-event-powershell",
    timestamp: "2025-01-01T00:00:00.000Z",
    category: "process",
    deviceId: "TEST-WORKSTATION",
    processName: "powershell.exe",
    parentProcessName: "winword.exe",
    commandLine: "powershell.exe -EncodedCommand test-fixture",
    message: "Test fixture for encoded PowerShell detection",
  },
]
