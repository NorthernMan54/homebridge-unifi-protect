/* Copyright(C) 2017-2026, HJD (https://github.com/hjdhjd). All rights reserved.
 *
 * event-capture.ts: Developer tooling to record the Protect realtime firehose to disk and replay it into the plugin.
 */
import type { RawPacket, TypedEvent } from "unifi-protect";
import { ProtectClient } from "unifi-protect";
import { createInterface } from "node:readline";
import { createReadStream } from "node:fs";
import { once } from "node:events";
import { open } from "node:fs/promises";
import { setTimeout as sleep } from "node:timers/promises";

/* Developer-only, environment-gated. Neither hook is a user-facing feature option:
 *
 *   UFP_RECORD=<file>        Append every raw frame each controller receives to <file> as NDJSON: one { mac, packet, t } object per line.
 *   UFP_REPLAY=<file>        Feed the frames in <file> through the classifier and into the live event router, in place of the controller's events.
 *   UFP_REPLAY_SPEED=<n>     Replay speed multiplier (default 1, real time). 0 replays with no delays.
 *
 * A replay only exercises the classified event path (smart detections, rings, access, tamper, auth, buttons). Device-state changes reach accessories through the
 * library's reduced state, which a replay does not touch.
 */
export interface CapturedFrame {

  mac: string;
  packet: RawPacket;
  t: number;
}

// Record the raw firehose for one controller until the signal aborts.
export async function recordFrames(client: ProtectClient, mac: string, file: string, signal: AbortSignal): Promise<void> {

  // Opening the file up front turns a bad path into a rejected promise the caller logs, rather than an unhandled stream error event.
  const handle = await open(file, "a");
  const out = handle.createWriteStream();
  let failure: Error | undefined;

  out.on("error", (error: Error) => failure ??= error);

  try {

    for await(const packet of client.rawPackets({ signal })) {

      if(failure) {

        throw failure;
      }

      // Respect backpressure so a slow disk cannot grow the write buffer without bound.
      if(!out.write(JSON.stringify({ mac, packet, t: Date.now() } satisfies CapturedFrame) + "\n")) {

        await once(out, "drain", { signal });
      }
    }
  } finally {

    out.end();
  }
}

// Replay a capture as classified events, preserving the original spacing between frames (scaled by speed). Frames recorded from another controller are skipped.
export async function *replayEvents(file: string, mac: string, signal: AbortSignal, speed = 1): AsyncGenerator<TypedEvent> {

  const lines = createInterface({ crlfDelay: Infinity, input: createReadStream(file) });
  let previous: number | undefined;

  try {

    for await(const line of lines) {

      if(signal.aborted) {

        return;
      }

      if(!line.trim()) {

        continue;
      }

      let frame: CapturedFrame;

      // A capture stopped mid-write can end in a partial line. Skip anything that does not parse rather than ending the event router.
      try {

        frame = JSON.parse(line) as CapturedFrame;
      } catch {

        continue;
      }

      if(frame.mac && (frame.mac !== mac)) {

        continue;
      }

      if((speed > 0) && (previous !== undefined) && (frame.t > previous)) {

        try {

          await sleep((frame.t - previous) / speed, undefined, { signal });
        } catch {

          return;
        }
      }

      previous = frame.t;

      const event = ProtectClient.classifyPacket(frame.packet);

      if(event) {

        yield event;
      }
    }
  } finally {

    lines.close();
  }
}
