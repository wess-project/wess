// In-browser escape instrumentation (the plan's "where stored data escapes"
// scope): a document-start program — Playwright evaluates it via
// context.add_init_script() before any page script runs — that wraps the
// page's own escape APIs and records what the page itself sends out:
//
//   - navigator.sendBeacon(url, data): the endpoint URL and a bounded
//     description of the payload — string-ish text, FormData form entries,
//     a decoded ArrayBuffer/TypedArray view, or a Blob/File reference the
//     probe reads a slice of later (a Blob has no synchronous read);
//   - BroadcastChannel.prototype.postMessage(message): the channel name and
//     the stringified message — every same-origin tab receives it;
//   - window.postMessage(message, '*'): wildcard-target messages only — a
//     targeted postMessage is not an escape surface, so it is not recorded;
//   - window.addEventListener('storage', ...): listener presence — every
//     storage write is broadcast to all same-origin tabs.
//
// The wrappers always call through to the originals with the original
// `this` and arguments: the page's beacons still go out, its listeners
// still fire, its messages still arrive — recording never changes what
// the page does, only what the audit can see.  A throwing hook never
// breaks the page's own call.
//
// Recording is bounded: per-kind record caps, a payload-text cap and a
// FormData form-entry cap.  Over-cap activity sets the kind's truncated
// flag instead of growing without bound, and the probe reports it.
// Values never leave the browser here — the recordings stay in the page;
// the probe (escapes_probe.js) matches them in-browser and only matched
// findings cross the IPC boundary.
//
// The init script takes no call arguments (Playwright evaluates it as script
// source) and is read straight (no matcher splice: it matches nothing), so
// the engine recording caps are substituted into the placeholders below.

(() => {
    if (typeof window === 'undefined' || window.__wessEscapes) return;

    // Recording caps: per-kind record count, per-payload text length, and
    // FormData form-entry count.  Injected from the engine config
    // (``probe_limits``) by ``build_escapes_init_script`` — the placeholder
    // tokens are replaced with the engine values before the page runs.
    const MAX_RECORDS = __MAX_ESCAPE_RECORDS__;
    const MAX_TEXT = __MAX_ESCAPE_TEXT__;
    const MAX_FORM_ENTRIES = __MAX_ESCAPE_FORM_ENTRIES__;

    const recording = {
        beacons: [],
        channels: [],
        postMessages: [],
        storageListeners: 0,
        truncated: { beacons: false, channels: false, postMessages: false, formEntries: false },
    };
    // Non-enumerable: the object-graph walker (Object.keys) must not see
    // the recording — the escape probe reports what the recording holds,
    // and a second "secret in the object graph" finding at an
    // audit-internal location would be noise.  Property access still
    // works for the probe and for the page's own code.
    Object.defineProperty(window, '__wessEscapes', {
        value: recording,
        writable: false,
        enumerable: false,
        configurable: true,
    });

    function clip(value) {
        return String(value).slice(0, MAX_TEXT);
    }

    // A message as bounded text: strings as-is, everything else through
    // JSON.stringify (cycles and symbol-only values fall back to String,
    // which is what the wire would coerce to).  Binary parts inside a
    // structured-clone message stringify to placeholders — not inspected,
    // documented limitation.
    function stringifyMessage(message) {
        if (typeof message === 'string') return clip(message);
        if (message === null || message === undefined) return '';
        try {
            const json = JSON.stringify(message);
            return clip(json === undefined ? String(message) : json);
        } catch {
            try {
                return clip(String(message));
            } catch {
                return '';
            }
        }
    }

    // One sendBeacon payload as a bounded descriptor:
    // { text, entries, blob, blobSize } — text for string-ish payloads,
    // entries for FormData fields (a File value records its name only,
    // with a null value), blob + blobSize for Blob/File (the probe reads
    // a slice under its own byte cap).
    function describePayload(data) {
        if (typeof data === 'string') return { text: clip(data), entries: null, blob: null, blobSize: 0 };
        if (data === null || data === undefined) return { text: '', entries: null, blob: null, blobSize: 0 };
        if (typeof Blob !== 'undefined' && data instanceof Blob) {
            return { text: null, entries: null, blob: data, blobSize: data.size };
        }
        if (typeof URLSearchParams !== 'undefined' && data instanceof URLSearchParams) {
            return { text: clip(data.toString()), entries: null, blob: null, blobSize: 0 };
        }
        if (typeof FormData !== 'undefined' && data instanceof FormData) {
            const entries = [];
            for (const [name, value] of data.entries()) {
                if (entries.length >= MAX_FORM_ENTRIES) {
                    recording.truncated.formEntries = true;
                    break;
                }
                entries.push([clip(name), typeof value === 'string' ? clip(value) : null]);
            }
            return { text: null, entries, blob: null, blobSize: 0 };
        }
        if (typeof ArrayBuffer !== 'undefined' && data instanceof ArrayBuffer) {
            const bytes = new Uint8Array(data.slice(0, MAX_TEXT));
            return { text: clip(new TextDecoder().decode(bytes)), entries: null, blob: null, blobSize: 0 };
        }
        if (typeof ArrayBuffer !== 'undefined' && ArrayBuffer.isView(data)) {
            const view = new Uint8Array(data.buffer, data.byteOffset, Math.min(data.byteLength, MAX_TEXT));
            return { text: clip(new TextDecoder().decode(view)), entries: null, blob: null, blobSize: 0 };
        }
        // Anything else goes on the wire as its String() conversion
        // ("[object Object]" and friends) — record the same truth.
        try {
            return { text: clip(data), entries: null, blob: null, blobSize: 0 };
        } catch {
            return { text: '', entries: null, blob: null, blobSize: 0 };
        }
    }

    // Wrap one API: record through the hook, then call the original with
    // the original `this` and arguments — the page's behaviour is
    // unchanged, and a throwing hook never breaks the call.
    function wrap(original, hook) {
        return function () {
            try {
                hook(this, arguments);
            } catch {
                // Recording never breaks the page's own call.
            }
            return original.apply(this, arguments);
        };
    }

    function patch(target, property, hook) {
        if (!target) return;
        const original = target[property];
        if (typeof original !== 'function') return;
        try {
            Object.defineProperty(target, property, {
                value: wrap(original, hook),
                writable: true,
                configurable: true,
                enumerable: true,
            });
        } catch {
            // Frozen or uncopyable target: the API stays unpatched.
        }
    }

    patch(typeof navigator !== 'undefined' ? navigator : null, 'sendBeacon', function (thisArg, args) {
        if (recording.beacons.length >= MAX_RECORDS) {
            recording.truncated.beacons = true;
            return;
        }
        recording.beacons.push({ url: String(args[0]), ...describePayload(args[1]) });
    });

    if (typeof BroadcastChannel !== 'undefined' && BroadcastChannel.prototype) {
        patch(BroadcastChannel.prototype, 'postMessage', function (thisArg, args) {
            if (recording.channels.length >= MAX_RECORDS) {
                recording.truncated.channels = true;
                return;
            }
            const name = thisArg && typeof thisArg.name === 'string' ? thisArg.name : '';
            recording.channels.push({ name: name, text: stringifyMessage(args[0]) });
        });
    }

    patch(window, 'postMessage', function (thisArg, args) {
        if (args[1] !== '*') return;
        if (recording.postMessages.length >= MAX_RECORDS) {
            recording.truncated.postMessages = true;
            return;
        }
        recording.postMessages.push({ text: stringifyMessage(args[0]) });
    });

    patch(window, 'addEventListener', function (thisArg, args) {
        if (args[0] === 'storage') recording.storageListeners += 1;
    });
})();
