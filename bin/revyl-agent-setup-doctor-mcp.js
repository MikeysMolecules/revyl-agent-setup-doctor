#!/usr/bin/env node
import { startMcpServer } from "../src/mcpServer.js";
startMcpServer({ workspaceRoot: process.env.REVYL_DOCTOR_ROOT || process.cwd() });
