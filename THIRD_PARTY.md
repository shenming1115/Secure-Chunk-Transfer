# Third-party browser dependency

The session topology uses **three.js 0.186.1** (r186), MIT licensed. All runtime
files are embedded and served from loopback. No CDN, remote asset, npm lifecycle
script, WebGPU module, worker, glTF loader or external model is used.

Official package: https://registry.npmjs.org/three/-/three-0.186.1.tgz

Upstream repository: https://github.com/mrdoob/three.js

Upstream npm gitHead: `9b4a2ac29c63ccb43fd51c5661f2f873ac2c39b8`

Official package integrity: `sha512-blFeqb49wRCSGUGj7gtpfnSGHy2lwDk94RhUmS1c/hTby70kvChbWpkJ4Pm1390LqzzvTmzgXKHPEafJwCb8jA==`

Package SHA-256: `8cd068708ea44f2c73c944b1cead2ba2f0d5c15c8fc194e5700f4e4f4a033fe7`

Files are byte-for-byte extractions from the verified package, with no local
patch, minification or transformation. Only the WebGL module and its core import
are distributed. The core exports optional loader classes, but the session view
does not instantiate loaders, fetch textures, load models, or create audio.

| Embedded file | Bytes | SHA-256 |
|---|---:|---|
| `internal/transferctl/consoleui/assets/vendor/three/three.module.js` | 662772 | `9052042d676cb0fdc1ddfefe193053f34b7ac0513a616fdac4535d49987812ea` |
| `internal/transferctl/consoleui/assets/vendor/three/three.core.js` | 1458113 | `9edde002b066a9a05676a6127f67735b62baf399bdea529f2f7e31657da769e6` |
| `internal/transferctl/consoleui/assets/vendor/three/LICENSE` | 1081 | `8b378ebe60e2fe500158cb0ac71cb5e8b7d92953c2abcc63a0eb90499653b5bc` |

The MIT notice is preserved as `assets/vendor/three/LICENSE`; it is also linked
from the view. `assets/vendor/three/SHA256SUMS` records the same extracted bytes.

Official API references used:

- https://threejs.org/docs/pages/WebGLRenderer.html
- https://threejs.org/docs/pages/InstancedMesh.html
- https://threejs.org/manual/pages/rendering-on-demand.html

WebGL2 is required by the upstream WebGL renderer. If unavailable, or when the
user prefers reduced motion, an equivalent local SVG view presents the same
recorded states, exact observations and evidence links. Reduced motion creates
no renderer or animation loop. Renderer sizing uses `setSize(w, h, false)` so the
strict CSP does not need an inline-style exception. No CSP relaxation is needed.

## Complete session embedded-resource budget

The eleven fixed-whitelist resources total **2287664 bytes** of uncompressed source. JavaScript totals **2239387 bytes** and CSS totals **33598 bytes**. No remote resource is loaded.

| Resource | Bytes | SHA-256 |
|---|---:|---|
| `session.html` | 13295 | `b8aabb6c9fad522fd3752e99fe6eeaae8903244ff0e096f0d2b04fc3831c56e7` |
| `session.js` | 64332 | `96fd11408101d5217c095e1f830175765654e605f220fa842b8d34fbd2f5be35` |
| `session-view-model.js` | 5575 | `5a8990241e94c74383d5f17983617da8502a658294aad900e1b26b9ea85acc4f` |
| `session.css` | 26862 | `7156ca63dba65dd51eef958fdb06b4ca06232003d5671c3fe767e93baec4c3e2` |
| `session-topology.js` | 37788 | `2a07c06e993616ef45c899fdac4d1b959b2d2e000e6b2b0864ea292b9b6d139e` |
| `session-topology-model.js` | 10807 | `dfcf77a260b9dd34b44a6a76c925eee9c7792003cfdfe655c5fee0d0cf53df75` |
| `session-topology.css` | 6736 | `7c67b13cd7d8e2656a3aed2945f66d78c6d50980d31ddad59f9701319e5843b5` |
| `session-icon.svg` | 303 | `479e634b5440eb098da969e3d27a67e9159c900aedb5b4b06691c83c50f04d86` |
| `vendor/three/three.module.js` | 662772 | `9052042d676cb0fdc1ddfefe193053f34b7ac0513a616fdac4535d49987812ea` |
| `vendor/three/three.core.js` | 1458113 | `9edde002b066a9a05676a6127f67735b62baf399bdea529f2f7e31657da769e6` |
| `vendor/three/LICENSE` | 1081 | `8b378ebe60e2fe500158cb0ac71cb5e8b7d92953c2abcc63a0eb90499653b5bc` |

The vendor SHA manifest is review evidence, not an HTTP asset.

## Offline accessibility test dependency

The browser regression harness uses **axe-core 4.14.0**, licensed under **MPL-2.0**.
The two unmodified upstream files are kept in `scripts/vendor/axe-core/`, with
their license and SHA256SUMS. They are test dependencies, excluded from the
embedded application and its fixed asset routes. The harness serves the pinned
script through a same-origin test-only Playwright route; it does not bypass or
relax CSP and makes no external requests.

Official release: https://github.com/dequelabs/axe-core/releases/tag/v4.14.0

Official package: https://registry.npmjs.org/axe-core/-/axe-core-4.14.0.tgz

Package integrity: `sha512-9WTZxEjsZ7b13TH8JPmbV2z8CHbl80/2hm3XPEG4JgNdQLK81IBRXmSxHfMAOkSqQeRxT/0dwNDz2GOm3zzpcQ==`

Package SHA-256: `2277b0a3ef47af9b52497faa3e71598e86e0a0e5e6eb295207a5657ede4709af`

| Test-only file | Bytes | SHA-256 |
|---|---:|---|
| `axe.min.js` | 652140 | `20c09fe157a8a34a30e241aaa1fcdade657734f08ab379ecfbeb7d45cc46e878` |
| `LICENSE` | 15921 | `af175b9d96ee93c21a036152e1b905b0b95304d4ae8c2c921c7609100ba8df7e` |

The unmodified test build and MPL notice are distributed for review. The
preferred-form upstream source is available at the fixed release tag:
https://github.com/dequelabs/axe-core/tree/v4.14.0

No local modification or transformation of axe-core is made. It is not a
runtime dependency.
