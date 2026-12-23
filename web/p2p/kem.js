// ML-KEM-768 (FIPS 203). build.py bundles the pinned package into dist/p2p/kem.js;
// browsers do not all offer it in WebCrypto yet.
export { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
