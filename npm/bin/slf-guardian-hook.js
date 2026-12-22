#!/usr/bin/env node
/** Standalone entry for the SLF Guardian hook: slf-guardian-hook claude|cursor|windsurf */
import { runHookCli } from "./slf-hook.js";

const code = await runHookCli(process.argv.slice(2));
process.exit(code || 0);
