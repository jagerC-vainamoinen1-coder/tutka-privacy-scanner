/**
 * Tutka — Yksityisyys- ja Seurantavahti
 * MAIN World Fingerprinting & Silent Tracking Sensor (content/page-hook.js)
 *
 * Runs at document_start in the MAIN world across all frames.
 * Wraps high-risk fingerprinting & silent tracking APIs with zero-overhead proxies,
 * applies profile-aware anti-fingerprinting countermeasures ('standard' | 'strict' | 'max')
 * when shieldEnabled is active, and emits rate-limited telemetry events to the isolated content script.
 */
(function () {
  'use strict';

  if (window.__tutkaHookInstalled) return;
  Object.defineProperty(window, '__tutkaHookInstalled', {
    value: true,
    writable: false,
    configurable: false
  });

  // Active anti-fingerprinting shield state & protection profile ('standard' | 'strict' | 'max')
  let shieldEnabled = document.documentElement?.dataset?.tutkaShield !== 'false';
  let protectionProfile = document.documentElement?.dataset?.tutkaProfile || 'strict';

  function isShieldActive() {
    const attr = document.documentElement?.dataset?.tutkaShield;
    if (attr === 'false') return false;
    if (attr === 'true') return true;
    return shieldEnabled;
  }

  function getProtectionProfile() {
    const attr = document.documentElement?.dataset?.tutkaProfile;
    if (attr === 'standard' || attr === 'strict' || attr === 'max') {
      return attr;
    }
    if (protectionProfile === 'standard' || protectionProfile === 'strict' || protectionProfile === 'max') {
      return protectionProfile;
    }
    return 'strict';
  }

  window.addEventListener(
    '__tutka_set_shield__',
    (event) => {
      try {
        const detail = event?.detail;
        if (typeof detail === 'boolean') {
          shieldEnabled = detail;
        } else if (detail && typeof detail === 'object') {
          if (typeof detail.enabled === 'boolean') {
            shieldEnabled = detail.enabled;
          }
          if (
            detail.profile === 'standard' ||
            detail.profile === 'strict' ||
            detail.profile === 'max'
          ) {
            protectionProfile = detail.profile;
          }
        }
      } catch {
        // Ignore malformed custom event payloads
      }
    },
    true
  );

  // Per-session odd deterministic salt (1..255) so bit 0 is always 1 while higher bits vary per session
  const sessionSalt = (((Math.random() * 127) | 0) * 2) + 1;

  // Rate-limiting state per API (max 1 event per API per 500ms, accumulating count)
  const rateLimitMap = new Map();
  const RATE_LIMIT_MS = 500;

  function emitTelemetry(api, category, categoryFi, risk, detail, blocked, increment = 1) {
    try {
      const now = performance.now();
      let entry = rateLimitMap.get(api);

      if (!entry) {
        entry = {
          lastSent: 0,
          pendingCount: 0,
          timer: null,
          latestPayload: null
        };
        rateLimitMap.set(api, entry);
      }

      entry.pendingCount += increment;
      entry.latestPayload = {
        api,
        category,
        categoryFi,
        risk,
        detail: String(detail || ''),
        blocked: Boolean(blocked),
        profile: getProtectionProfile()
      };

      const elapsed = now - entry.lastSent;
      if (elapsed >= RATE_LIMIT_MS && !entry.timer) {
        const countToSend = entry.pendingCount;
        entry.pendingCount = 0;
        entry.lastSent = now;
        window.dispatchEvent(
          new CustomEvent('__tutka_telemetry__', {
            detail: {
              ...entry.latestPayload,
              count: countToSend
            }
          })
        );
      } else if (!entry.timer) {
        const waitMs = Math.max(50, RATE_LIMIT_MS - elapsed);
        entry.timer = setTimeout(() => {
          entry.timer = null;
          if (entry.pendingCount > 0 && entry.latestPayload) {
            const countToSend = entry.pendingCount;
            entry.pendingCount = 0;
            entry.lastSent = performance.now();
            window.dispatchEvent(
              new CustomEvent('__tutka_telemetry__', {
                detail: {
                  ...entry.latestPayload,
                  count: countToSend
                }
              })
            );
          }
        }, waitMs);
      }
    } catch {
      // Never allow telemetry emission to break host page execution
    }
  }

  /**
   * Helper to safely wrap prototype methods while preserving function name & length.
   */
  function wrapMethod(proto, methodName, wrapperFactory) {
    if (!proto) return;
    try {
      const descriptor = Object.getOwnPropertyDescriptor(proto, methodName);
      if (!descriptor || typeof descriptor.value !== 'function') return;
      const original = descriptor.value;
      const wrapped = wrapperFactory(original);

      try {
        Object.defineProperty(wrapped, 'name', { value: original.name, configurable: true });
        Object.defineProperty(wrapped, 'length', { value: original.length, configurable: true });
      } catch {
        // Ignore if non-configurable
      }

      Object.defineProperty(proto, methodName, {
        ...descriptor,
        value: wrapped
      });
    } catch {
      // Ignore if property is locked by host page
    }
  }

  // ============================================================================
  // 1. Canvas Fingerprinting Detection & Profile-Aware 1-Bit Pixel Noise Shield
  // ============================================================================
  const textRenderedCanvases = new WeakSet();
  const noisedCanvases = new WeakSet();
  const rawGetImageData =
    typeof CanvasRenderingContext2D !== 'undefined'
      ? CanvasRenderingContext2D.prototype.getImageData
      : null;

  function shouldNoiseCanvas(w, h, hasText) {
    if (!isShieldActive()) return false;
    const profile = getProtectionProfile();
    if (profile === 'standard') {
      // Standard profile: only inject noise on small hidden/badge canvases (<= 300x100)
      return w > 0 && w <= 300 && h > 0 && h <= 100;
    }
    // Strict & Max profiles: inject noise on typical fingerprinting sizes or text/emoji canvases
    return (w > 0 && w <= 400 && h > 0 && h <= 150) || hasText;
  }

  if (typeof CanvasRenderingContext2D !== 'undefined') {
    const ctxProto = CanvasRenderingContext2D.prototype;

    wrapMethod(ctxProto, 'fillText', (original) => {
      return function (...args) {
        if (this && this.canvas) {
          textRenderedCanvases.add(this.canvas);
        }
        return original.apply(this, args);
      };
    });

    wrapMethod(ctxProto, 'strokeText', (original) => {
      return function (...args) {
        if (this && this.canvas) {
          textRenderedCanvases.add(this.canvas);
        }
        return original.apply(this, args);
      };
    });

    wrapMethod(ctxProto, 'getImageData', (original) => {
      return function (...args) {
        const imageData = original.apply(this, args);
        try {
          const canvas = this?.canvas;
          const w = Number(canvas?.width ?? args[2] ?? 0);
          const h = Number(canvas?.height ?? args[3] ?? 0);
          const hasText = canvas ? textRenderedCanvases.has(canvas) : false;
          const isTypicalFpSize = (w > 0 && w <= 400 && h > 0 && h <= 150) || hasText;

          if (isTypicalFpSize || (w >= 16 && h >= 16)) {
            const shield = shouldNoiseCanvas(w, h, hasText);
            if (
              shield &&
              imageData &&
              imageData.data &&
              imageData.data.length >= 16 &&
              (!canvas || !noisedCanvases.has(canvas))
            ) {
              const data = imageData.data;
              const len = data.length;
              const step = Math.max(4, Math.floor(len / 32) * 4);
              for (let i = 0; i < len; i += step) {
                data[i] = data[i] ^ 1;
                if (i + 1 < len) {
                  data[i + 1] = data[i + 1] ^ ((sessionSalt >> ((i >> 2) % 7)) & 1);
                }
              }
            }
            emitTelemetry(
              'CanvasRenderingContext2D.getImageData',
              'canvas',
              'Canvas-sormenjälki',
              'high',
              `Pikselidatan luku (${w}×${h}px${hasText ? ', teksti/emoji' : ''})`,
              shield
            );
          }
        } catch {
          // Safe fallback
        }
        return imageData;
      };
    });
  }

  /**
   * Applies subtle 1-bit pixel noise to a 2D canvas before serialization if active profile requires it.
   */
  function maybeApplyCanvasNoise(canvas) {
    if (!canvas) return { isFpCandidate: false, noised: false, w: 0, h: 0, hasText: false };
    const w = Number(canvas.width || 0);
    const h = Number(canvas.height || 0);
    const hasText = textRenderedCanvases.has(canvas);
    const isFpSize = w > 0 && w <= 400 && h > 0 && h <= 150;
    const isFpCandidate = isFpSize || hasText;
    const shouldNoise = shouldNoiseCanvas(w, h, hasText);

    let noised = false;
    if (shouldNoise && !noisedCanvases.has(canvas)) {
      try {
        const ctx = canvas.getContext('2d');
        if (ctx && rawGetImageData && w > 0 && h > 0) {
          const sampleW = Math.min(w, 16);
          const sampleH = Math.min(h, 16);
          const imgData = rawGetImageData.call(ctx, 0, 0, sampleW, sampleH);
          const d = imgData.data;
          if (d && d.length >= 4) {
            for (let i = 0; i < d.length; i += 16) {
              d[i] = d[i] ^ 1;
              if (i + 1 < d.length) {
                d[i + 1] = d[i + 1] ^ ((sessionSalt >> ((i >> 4) % 7)) & 1);
              }
            }
            ctx.putImageData(imgData, 0, 0);
            noisedCanvases.add(canvas);
            noised = true;
          }
        }
      } catch {
        // Canvas may be WebGL or cross-origin tainted; still report telemetry safely
      }
    } else if (shouldNoise && noisedCanvases.has(canvas)) {
      noised = true;
    }

    return { isFpCandidate, noised, w, h, hasText, shouldNoise };
  }

  if (typeof HTMLCanvasElement !== 'undefined') {
    const canvasProto = HTMLCanvasElement.prototype;

    wrapMethod(canvasProto, 'toDataURL', (original) => {
      return function (...args) {
        try {
          const { noised, w, h, hasText, shouldNoise } = maybeApplyCanvasNoise(this);
          const shield = Boolean(shouldNoise || noised);
          emitTelemetry(
            'HTMLCanvasElement.toDataURL',
            'canvas',
            'Canvas-sormenjälki',
            'high',
            `Canvas-kuvan sarjoitus (${w}×${h}px${hasText ? ', teksti/emoji' : ''})`,
            shield
          );
        } catch {
          // Ignore
        }
        return original.apply(this, args);
      };
    });

    wrapMethod(canvasProto, 'toBlob', (original) => {
      return function (...args) {
        try {
          const { noised, w, h, hasText, shouldNoise } = maybeApplyCanvasNoise(this);
          const shield = Boolean(shouldNoise || noised);
          emitTelemetry(
            'HTMLCanvasElement.toBlob',
            'canvas',
            'Canvas-sormenjälki',
            'high',
            `Canvas-binääriobjektin luonti (${w}×${h}px${hasText ? ', teksti/emoji' : ''})`,
            shield
          );
        } catch {
          // Ignore
        }
        return original.apply(this, args);
      };
    });
  }

  // ============================================================================
  // 2. WebGL Fingerprinting Detection & Renderer Spoofing ('strict' & 'max')
  // ============================================================================
  const UNMASKED_VENDOR_WEBGL = 0x9245; // 37445
  const UNMASKED_RENDERER_WEBGL = 0x9246; // 37446

  function shouldSpoofWebGL() {
    if (!isShieldActive()) return false;
    const profile = getProtectionProfile();
    return profile === 'strict' || profile === 'max';
  }

  function hookWebGLPrototype(Proto, contextName) {
    if (!Proto || !Proto.prototype) return;

    wrapMethod(Proto.prototype, 'getParameter', (original) => {
      return function (pname, ...rest) {
        if (pname === UNMASKED_VENDOR_WEBGL || pname === UNMASKED_RENDERER_WEBGL) {
          const isVendor = pname === UNMASKED_VENDOR_WEBGL;
          const paramLabel = isVendor ? 'UNMASKED_VENDOR_WEBGL (37445)' : 'UNMASKED_RENDERER_WEBGL (37446)';
          const shield = shouldSpoofWebGL();

          emitTelemetry(
            `${contextName}.getParameter`,
            'webgl',
            'WebGL-näytönohjaintunnistus',
            'high',
            `Kysely: ${paramLabel}`,
            shield
          );

          if (shield) {
            return isVendor ? 'Generic GPU Vendor' : 'Generic WebGL Renderer';
          }
        }
        return original.call(this, pname, ...rest);
      };
    });

    wrapMethod(Proto.prototype, 'getExtension', (original) => {
      return function (name, ...rest) {
        if (typeof name === 'string' && name.toUpperCase() === 'WEBGL_DEBUG_RENDERER_INFO') {
          const shield = shouldSpoofWebGL();
          emitTelemetry(
            `${contextName}.getExtension`,
            'webgl',
            'WebGL-näytönohjaintunnistus',
            'high',
            'Laajennus: WEBGL_debug_renderer_info',
            shield
          );
        }
        return original.call(this, name, ...rest);
      };
    });
  }

  if (typeof WebGLRenderingContext !== 'undefined') {
    hookWebGLPrototype(WebGLRenderingContext, 'WebGLRenderingContext');
  }
  if (typeof WebGL2RenderingContext !== 'undefined') {
    hookWebGLPrototype(WebGL2RenderingContext, 'WebGL2RenderingContext');
  }

  // ============================================================================
  // 3. AudioContext Fingerprinting Detection & Float Noise Shield ('strict' & 'max')
  // ============================================================================
  const noisedAudioBuffers = new WeakSet();

  function shouldNoiseAudio() {
    if (!isShieldActive()) return false;
    const profile = getProtectionProfile();
    return profile === 'strict' || profile === 'max';
  }

  if (typeof OfflineAudioContext !== 'undefined') {
    wrapMethod(OfflineAudioContext.prototype, 'startRendering', (original) => {
      return function (...args) {
        try {
          const shield = shouldNoiseAudio();
          emitTelemetry(
            'OfflineAudioContext.startRendering',
            'audio',
            'Äänisormenjälki (AudioContext)',
            'high',
            `Offline-ääniprosessointi (${this.length || 0} näytettä @ ${this.sampleRate || 0}Hz)`,
            shield
          );
        } catch {
          // Ignore
        }
        return original.apply(this, args);
      };
    });
  }

  if (typeof AudioBuffer !== 'undefined') {
    wrapMethod(AudioBuffer.prototype, 'getChannelData', (original) => {
      return function (channel, ...rest) {
        const channelData = original.call(this, channel, ...rest);
        try {
          const shield = shouldNoiseAudio();
          if (shield && channelData && channelData.length > 0 && !noisedAudioBuffers.has(channelData)) {
            noisedAudioBuffers.add(channelData);
            const step = Math.max(1, Math.floor(channelData.length / 64));
            for (let i = 0; i < channelData.length; i += step) {
              const offsetSign = ((i + sessionSalt) % 2 === 0) ? 1 : -1;
              channelData[i] += 1e-7 * offsetSign;
            }
          }
          emitTelemetry(
            'AudioBuffer.getChannelData',
            'audio',
            'Äänisormenjälki (AudioContext)',
            'high',
            `Äänikanavan ${channel ?? 0} puskuridatan luku (${channelData?.length || 0} näytettä)`,
            shield
          );
        } catch {
          // Ignore
        }
        return channelData;
      };
    });
  }

  // ============================================================================
  // 4. WebRTC Local IP Leak / STUN Probing Detection & 'max' Profile Blocking
  // ============================================================================
  const PRIVATE_IP_REGEX =
    /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3}|fe80:[0-9a-fA-F:]+|fc[0-9a-fA-F]{2}:[0-9a-fA-F:]+|fd[0-9a-fA-F]{2}:[0-9a-fA-F:]+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\.local)\b/g;

  function isMaxProtectionActive() {
    return isShieldActive() && getProtectionProfile() === 'max';
  }

  function wrapIceCandidateListener(listener) {
    if (typeof listener !== 'function') return listener;
    return function (event) {
      if (isMaxProtectionActive() && event?.candidate?.candidate) {
        const rawCand = String(event.candidate.candidate);
        if (PRIVATE_IP_REGEX.test(rawCand) || rawCand.includes(' typ host ') || rawCand.includes(' typ srflx ')) {
          emitTelemetry(
            'RTCPeerConnection.onicecandidate',
            'webrtc',
            'WebRTC IP-osoitteen urkinta',
            'high',
            'Estetty paikallisen LAN/STUN ICE-ehdokkaan vuoto (Maksimaalinen suojaus)',
            true
          );
          return;
        }
      }
      return listener.call(this, event);
    };
  }

  function hookRTCPeerConnection(propName) {
    const OriginalRTC = window[propName];
    if (typeof OriginalRTC !== 'function') return;

    try {
      const WrappedRTC = function (config, ...rest) {
        let effectiveConfig = config;
        const maxBlock = isMaxProtectionActive();

        try {
          const iceServers = Array.isArray(config?.iceServers) ? config.iceServers : [];
          const urls = [];
          for (const srv of iceServers) {
            if (typeof srv?.urls === 'string') urls.push(srv.urls);
            else if (Array.isArray(srv?.urls)) urls.push(...srv.urls);
            else if (typeof srv?.url === 'string') urls.push(srv.url);
          }

          if (maxBlock && config && typeof config === 'object') {
            // Strip non-relay STUN servers in 'max' protection profile to prevent STUN IP leaks
            effectiveConfig = {
              ...config,
              iceServers: [],
              iceTransportPolicy: 'relay'
            };
          }

          const detailStr =
            urls.length > 0
              ? `${maxBlock ? 'Estetty STUN/ICE: ' : 'STUN/ICE-palvelimet: '}${urls.slice(0, 2).join(', ')}`
              : 'Paikallisen IP-osoitteen tai ICE-ehdokkaiden luotaaminen';

          emitTelemetry(
            'RTCPeerConnection',
            'webrtc',
            'WebRTC IP-osoitteen urkinta',
            'high',
            detailStr,
            maxBlock
          );
        } catch {
          // Ignore
        }

        const instance = new OriginalRTC(effectiveConfig, ...rest);

        try {
          const origAddEventListener = instance.addEventListener;
          if (typeof origAddEventListener === 'function') {
            instance.addEventListener = function (type, listener, options) {
              if (type === 'icecandidate' && typeof listener === 'function') {
                return origAddEventListener.call(this, type, wrapIceCandidateListener(listener), options);
              }
              return origAddEventListener.call(this, type, listener, options);
            };
          }

          const protoDesc = Object.getOwnPropertyDescriptor(OriginalRTC.prototype, 'onicecandidate');
          if (protoDesc && protoDesc.set) {
            Object.defineProperty(instance, 'onicecandidate', {
              configurable: true,
              enumerable: true,
              get() {
                return protoDesc.get ? protoDesc.get.call(this) : null;
              },
              set(fn) {
                protoDesc.set.call(this, wrapIceCandidateListener(fn));
              }
            });
          }
        } catch {
          // Ignore
        }

        return instance;
      };

      WrappedRTC.prototype = OriginalRTC.prototype;
      Object.setPrototypeOf(WrappedRTC, OriginalRTC);

      wrapMethod(OriginalRTC.prototype, 'createDataChannel', (original) => {
        return function (label, ...rest) {
          const maxBlock = isMaxProtectionActive();
          emitTelemetry(
            'RTCPeerConnection.createDataChannel',
            'webrtc',
            'WebRTC IP-osoitteen urkinta',
            'high',
            `WebRTC-datakanava (${String(label || 'default').slice(0, 40)})`,
            maxBlock
          );
          return original.call(this, label, ...rest);
        };
      });

      window[propName] = WrappedRTC;
    } catch {
      // Ignore if locked
    }
  }

  hookRTCPeerConnection('RTCPeerConnection');
  hookRTCPeerConnection('webkitRTCPeerConnection');

  // ============================================================================
  // 5. Navigator High-Entropy, Battery & Beacon Probing (+ 'max' Profile Spoofing/Blocking)
  // ============================================================================
  try {
    const uaData = navigator.userAgentData;
    if (uaData) {
      const uaProto = Object.getPrototypeOf(uaData);
      if (uaProto && typeof uaProto.getHighEntropyValues === 'function') {
        wrapMethod(uaProto, 'getHighEntropyValues', (original) => {
          return function (hints, ...rest) {
            const maxBlock = isMaxProtectionActive();
            const hintList = Array.isArray(hints) ? hints.join(', ') : String(hints || '');
            emitTelemetry(
              'navigator.userAgentData.getHighEntropyValues',
              'hardware',
              'Laitteiston tarkka profilointi',
              'medium',
              `Korkean entropian laitetiedot: ${hintList.slice(0, 80)}`,
              maxBlock
            );
            if (maxBlock) {
              return Promise.resolve({
                architecture: 'x86',
                bitness: '64',
                brands: Array.isArray(this.brands) ? this.brands : [],
                mobile: false,
                model: '',
                platform: 'Linux',
                platformVersion: '6.0.0',
                uaFullVersion: '128.0.0.0',
                fullVersionList: [],
                wow64: false,
                spoofedByTutka: true
              });
            }
            return original.call(this, hints, ...rest);
          };
        });
      }
    }
  } catch {
    // Ignore
  }

  if (typeof Navigator !== 'undefined') {
    if (typeof Navigator.prototype.getBattery === 'function') {
      wrapMethod(Navigator.prototype.getBattery, 'name', () => {});
      wrapMethod(Navigator.prototype, 'getBattery', (original) => {
        return function (...args) {
          const maxBlock = isMaxProtectionActive();
          emitTelemetry(
            'navigator.getBattery',
            'battery',
            'Akun tilan seuranta',
            'medium',
            maxBlock
              ? 'Estetty tarkka akkuprofilointi — palautettu vakiotila (100%, latauksessa)'
              : 'Akun varaustason ja latausajan kysely (Battery Status API)',
            maxBlock
          );
          if (maxBlock) {
            const spoofedBattery = {
              charging: true,
              chargingTime: 0,
              dischargingTime: Infinity,
              level: 1.0,
              onchargingchange: null,
              onchargingtimechange: null,
              ondischargingtimechange: null,
              onlevelchange: null,
              addEventListener() {},
              removeEventListener() {},
              dispatchEvent() {
                return true;
              }
            };
            return Promise.resolve(spoofedBattery);
          }
          return original.apply(this, args);
        };
      });
    }

    if (typeof Navigator.prototype.sendBeacon === 'function') {
      wrapMethod(Navigator.prototype, 'sendBeacon', (original) => {
        return function (url, ...rest) {
          let targetHost = String(url || '');
          let isThirdParty = false;
          try {
            const parsed = new URL(String(url), location.href);
            targetHost = parsed.hostname || parsed.href;
            isThirdParty = Boolean(parsed.hostname && parsed.hostname !== location.hostname);
          } catch {
            // Keep raw url
          }

          const maxBlock = isMaxProtectionActive() && isThirdParty;
          emitTelemetry(
            'navigator.sendBeacon',
            'beacon',
            'Taustaseurantaviesti (Beacon)',
            'medium',
            `${maxBlock ? 'Estetty 3. osapuolen beacon: ' : 'Kohde: '}${targetHost.slice(0, 100)}`,
            maxBlock
          );

          if (maxBlock) {
            return true;
          }
          return original.call(this, url, ...rest);
        };
      });
    }
  }

  // ============================================================================
  // 6. Font Enumeration Detection (document.fonts.check > 15 times within 2s)
  // ============================================================================
  try {
    const fontCheckWindowMs = 2000;
    const fontCheckThreshold = 15;
    let fontWindowStart = 0;
    let fontCheckCount = 0;
    const probedFontSamples = [];

    const hookFontCheck = (proto) => {
      if (!proto || typeof proto.check !== 'function') return;
      wrapMethod(proto, 'check', (original) => {
        return function (font, ...rest) {
          try {
            const now = performance.now();
            if (now - fontWindowStart > fontCheckWindowMs) {
              fontWindowStart = now;
              fontCheckCount = 0;
              probedFontSamples.length = 0;
            }
            fontCheckCount += 1;
            if (probedFontSamples.length < 4 && typeof font === 'string') {
              probedFontSamples.push(font.slice(0, 32));
            }

            if (fontCheckCount > fontCheckThreshold) {
              emitTelemetry(
                'document.fonts.check',
                'font',
                'Fonttilistan sormenjälkiskannaus',
                'medium',
                `Skannattu ${fontCheckCount} fonttia (${probedFontSamples.join(', ')})`,
                false
              );
            }
          } catch {
            // Ignore
          }
          return original.call(this, font, ...rest);
        };
      });
    };

    if (typeof FontFaceSet !== 'undefined' && FontFaceSet.prototype) {
      hookFontCheck(FontFaceSet.prototype);
    } else if (document.fonts) {
      hookFontCheck(Object.getPrototypeOf(document.fonts));
    }
  } catch {
    // Ignore
  }
})();
