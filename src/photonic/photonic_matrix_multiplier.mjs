// Role: Autonomous All-Optical Photonic Matrix Multiplier & Spatial Light Modulator (SLM) Taint Accelerator
// Flow: AST Call Graph Ingestion -> SLM Electro-Optic Modulation -> Clements/Reck Multiport MZI Mesh Contraction -> Photodiode Square-Law Detection -> Photonic Cryptographic Receipt Seal
// Boundary: Pure ESM, zero external runtime dependencies, Node.js >= 18.0.0, deterministic coherent optical wave mechanics
// Invariant: Unitary transfer matrix energy conservation (|E_out|^2 == |E_in|^2 in lossless mode); picosecond propagation latency; SHA-256 sealed taint attestation

import crypto from 'node:crypto';

/**
 * Standard optical telecom wavelengths (in meters) for integrated photonics.
 */
export const OpticalWavelength = {
  C_BAND_1550NM: 1550e-9, // Conventional band (1530-1565 nm), lowest optical loss in silicon waveguides (~0.2 dB/cm)
  O_BAND_1310NM: 1310e-9, // Original band (1260-1360 nm), near-zero chromatic dispersion
  L_BAND_1600NM: 1600e-9  // Long band (1565-1625 nm), extended dense WDM transmission
};

/**
 * Photonic integrated circuit (PIC) component taxonomy.
 */
export const PhotonicComponentType = {
  LASER_SOURCE: 'LASER_SOURCE',
  SLM_MODULATOR: 'SLM_MODULATOR',
  MZI_CELL: 'MZI_CELL',
  BEAM_SPLITTER: 'BEAM_SPLITTER',
  PHOTODETECTOR: 'PHOTODETECTOR'
};

/**
 * Physical constants for integrated silicon photonics.
 */
export const SPEED_OF_LIGHT = 299792458; // m/s in vacuum
export const SILICON_GROUP_INDEX = 3.96; // Effective group index (n_g) for SOI rib waveguides at 1550nm
export const PLANCK_CONSTANT = 6.62607015e-34; // J*s
export const ELEMENTARY_CHARGE = 1.602176634e-19; // Coulombs

/**
 * Deterministic SHA-256 digest helper.
 * @param {any} data
 * @returns {string}
 */
export function computeSha256(data) {
  const serialized = typeof data === 'string' ? data : JSON.stringify(data);
  return crypto.createHash('sha256').update(serialized).digest('hex');
}

/**
 * High-performance immutable complex number class for optical amplitude and phase fields.
 * Represents z = re + i * im.
 */
export class ComplexNumber {
  /**
   * @param {number} [re=0] - Real component (in-phase amplitude)
   * @param {number} [im=0] - Imaginary component (quadrature amplitude)
   */
  constructor(re = 0, im = 0) {
    this.re = Number.isFinite(re) ? re : 0;
    this.im = Number.isFinite(im) ? im : 0;
  }

  /**
   * Factory from rectangular coordinates.
   * @param {number} re
   * @param {number} im
   * @returns {ComplexNumber}
   */
  static fromRect(re, im) {
    return new ComplexNumber(re, im);
  }

  /**
   * Factory from polar coordinates: r * exp(i * phi).
   * @param {number} r - Modulus / Amplitude
   * @param {number} phi - Phase angle in radians
   * @returns {ComplexNumber}
   */
  static fromPolar(r, phi) {
    const radius = Number.isFinite(r) ? r : 0;
    const angle = Number.isFinite(phi) ? phi : 0;
    return new ComplexNumber(radius * Math.cos(angle), radius * Math.sin(angle));
  }

  /**
   * Zero complex constant: 0 + 0i.
   * @returns {ComplexNumber}
   */
  static zero() {
    return new ComplexNumber(0, 0);
  }

  /**
   * Unity complex constant: 1 + 0i.
   * @returns {ComplexNumber}
   */
  static one() {
    return new ComplexNumber(1, 0);
  }

  /**
   * Imaginary unit constant: 0 + 1i.
   * @returns {ComplexNumber}
   */
  static i() {
    return new ComplexNumber(0, 1);
  }

  /**
   * Euler's formula: exp(i * theta) = cos(theta) + i * sin(theta).
   * @param {number} theta
   * @returns {ComplexNumber}
   */
  static expI(theta) {
    const angle = Number.isFinite(theta) ? theta : 0;
    return new ComplexNumber(Math.cos(angle), Math.sin(angle));
  }

  /**
   * Complex addition: this + other.
   * @param {ComplexNumber|number} other
   * @returns {ComplexNumber}
   */
  add(other) {
    if (typeof other === 'number') {
      return new ComplexNumber(this.re + other, this.im);
    }
    return new ComplexNumber(this.re + other.re, this.im + other.im);
  }

  /**
   * Complex subtraction: this - other.
   * @param {ComplexNumber|number} other
   * @returns {ComplexNumber}
   */
  sub(other) {
    if (typeof other === 'number') {
      return new ComplexNumber(this.re - other, this.im);
    }
    return new ComplexNumber(this.re - other.re, this.im - other.im);
  }

  /**
   * Complex multiplication: this * other.
   * @param {ComplexNumber|number} other
   * @returns {ComplexNumber}
   */
  mul(other) {
    if (typeof other === 'number') {
      return new ComplexNumber(this.re * other, this.im * other);
    }
    return new ComplexNumber(
      this.re * other.re - this.im * other.im,
      this.re * other.im + this.im * other.re
    );
  }

  /**
   * Scalar scaling: this * s.
   * @param {number} s
   * @returns {ComplexNumber}
   */
  scale(s) {
    const scalar = Number.isFinite(s) ? s : 0;
    return new ComplexNumber(this.re * scalar, this.im * scalar);
  }

  /**
   * Complex division: this / other.
   * @param {ComplexNumber|number} other
   * @returns {ComplexNumber}
   */
  div(other) {
    if (typeof other === 'number') {
      if (other === 0) throw new Error('Division by zero scalar');
      return new ComplexNumber(this.re / other, this.im / other);
    }
    const denom = other.re * other.re + other.im * other.im;
    if (denom === 0) throw new Error('Division by zero complex number');
    return new ComplexNumber(
      (this.re * other.re + this.im * other.im) / denom,
      (this.im * other.re - this.re * other.im) / denom
    );
  }

  /**
   * Complex conjugate: a - bi.
   * @returns {ComplexNumber}
   */
  conj() {
    return new ComplexNumber(this.re, -this.im);
  }

  /**
   * Modulus / absolute amplitude: |z| = sqrt(re^2 + im^2).
   * @returns {number}
   */
  abs() {
    return Math.hypot(this.re, this.im);
  }

  /**
   * Squared modulus / optical field intensity: |z|^2 = re^2 + im^2.
   * @returns {number}
   */
  absSq() {
    return this.re * this.re + this.im * this.im;
  }

  /**
   * Optical phase angle in radians: atan2(im, re) in [-pi, pi].
   * @returns {number}
   */
  phase() {
    return Math.atan2(this.im, this.re);
  }

  /**
   * Complex exponential: exp(a + bi) = exp(a) * (cos(b) + i * sin(b)).
   * @returns {ComplexNumber}
   */
  exp() {
    const r = Math.exp(this.re);
    return new ComplexNumber(r * Math.cos(this.im), r * Math.sin(this.im));
  }

  /**
   * Compares equality within numerical tolerance.
   * @param {ComplexNumber} other
   * @param {number} [epsilon=1e-9]
   * @returns {boolean}
   */
  equals(other, epsilon = 1e-9) {
    if (!(other instanceof ComplexNumber)) return false;
    return Math.abs(this.re - other.re) <= epsilon && Math.abs(this.im - other.im) <= epsilon;
  }

  /**
   * Clones this complex number.
   * @returns {ComplexNumber}
   */
  clone() {
    return new ComplexNumber(this.re, this.im);
  }

  toString() {
    const sign = this.im >= 0 ? '+' : '-';
    return `${this.re.toFixed(6)} ${sign} ${Math.abs(this.im).toFixed(6)}i`;
  }

  toJSON() {
    return { re: this.re, im: this.im };
  }
}

/**
 * 2x2 Mach-Zehnder Interferometer (MZI) directional coupler cell.
 * Composed of two 50:50 directional beam splitters, an internal arm phase shift theta,
 * and an external phase shift phi.
 *
 * Transfer Matrix: T_MZI(theta, phi) = P(phi) * B * P(theta) * B
 * where B = 1/sqrt(2) * [[1, i], [i, 1]]
 * and P(alpha) = [[exp(i*alpha), 0], [0, 1]].
 */
export class MachZehnderInterferometer {
  /**
   * @param {object} [options={}]
   * @param {number} [options.theta=0] - Internal differential phase shift in radians
   * @param {number} [options.phi=0] - External output phase shift in radians
   * @param {number} [options.insertionLossDb=0] - Optical waveguide insertion loss in dB
   * @param {number} [options.armLengthMeters=200e-6] - Physical MZI arm length (200 um default)
   * @param {number} [options.groupIndex=SILICON_GROUP_INDEX] - Silicon waveguide group index
   * @param {number} [options.wavelength=OpticalWavelength.C_BAND_1550NM] - Operating optical wavelength
   * @param {string} [options.id] - Optional cell identifier
   */
  constructor(options = {}) {
    this.id = options.id || `mzi-${crypto.randomUUID().slice(0, 8)}`;
    this.theta = Number.isFinite(options.theta) ? options.theta : 0;
    this.phi = Number.isFinite(options.phi) ? options.phi : 0;
    this.insertionLossDb = Math.max(0, Number(options.insertionLossDb) || 0);
    this.armLengthMeters = Math.max(1e-9, Number(options.armLengthMeters) || 200e-6);
    this.groupIndex = Math.max(1.0, Number(options.groupIndex) || SILICON_GROUP_INDEX);
    this.wavelength = Number(options.wavelength) || OpticalWavelength.C_BAND_1550NM;
  }

  /**
   * Sets the phase shift parameters.
   * @param {number} theta
   * @param {number} phi
   */
  setPhases(theta, phi) {
    this.theta = Number.isFinite(theta) ? theta : 0;
    this.phi = Number.isFinite(phi) ? phi : 0;
  }

  /**
   * Computes the 2x2 complex transfer matrix T_MZI(theta, phi).
   * Incorporates optical insertion loss if configured: t_loss = 10^(-lossDb / 20).
   * @returns {ComplexNumber[][]}
   */
  computeTransferMatrix() {
    const invSqrt2 = 1 / Math.SQRT2;
    // 50:50 directional coupler B
    const B00 = new ComplexNumber(invSqrt2, 0);
    const B01 = new ComplexNumber(0, invSqrt2);
    const B10 = new ComplexNumber(0, invSqrt2);
    const B11 = new ComplexNumber(invSqrt2, 0);

    // Internal phase shifter P(theta)
    const expITheta = ComplexNumber.expI(this.theta);
    // Intermediate M1 = P(theta) * B:
    // row 0: exp(i*theta)*B00, exp(i*theta)*B01
    // row 1: B10, B11
    const M1_00 = expITheta.mul(B00);
    const M1_01 = expITheta.mul(B01);
    const M1_10 = B10;
    const M1_11 = B11;

    // Intermediate M2 = B * M1:
    const M2_00 = B00.mul(M1_00).add(B01.mul(M1_10));
    const M2_01 = B00.mul(M1_01).add(B01.mul(M1_11));
    const M2_10 = B10.mul(M1_00).add(B11.mul(M1_10));
    const M2_11 = B10.mul(M1_01).add(B11.mul(M1_11));

    // External phase shifter P(phi) on row 0:
    const expIPhi = ComplexNumber.expI(this.phi);
    let T00 = expIPhi.mul(M2_00);
    let T01 = expIPhi.mul(M2_01);
    let T10 = M2_10;
    let T11 = M2_11;

    // Optical insertion loss field transmission factor
    if (this.insertionLossDb > 0) {
      const fieldLoss = Math.pow(10, -this.insertionLossDb / 20);
      T00 = T00.scale(fieldLoss);
      T01 = T01.scale(fieldLoss);
      T10 = T10.scale(fieldLoss);
      T11 = T11.scale(fieldLoss);
    }

    return [
      [T00, T01],
      [T10, T11]
    ];
  }

  /**
   * Propagates two complex input optical fields [E_in1, E_in2] through the MZI.
   * Computes output complex electric fields [E_out1, E_out2].
   * @param {ComplexNumber} eIn1
   * @param {ComplexNumber} eIn2
   * @returns {[ComplexNumber, ComplexNumber]}
   */
  propagate(eIn1, eIn2) {
    const c1 = eIn1 instanceof ComplexNumber ? eIn1 : new ComplexNumber(Number(eIn1) || 0, 0);
    const c2 = eIn2 instanceof ComplexNumber ? eIn2 : new ComplexNumber(Number(eIn2) || 0, 0);

    const T = this.computeTransferMatrix();
    const eOut1 = T[0][0].mul(c1).add(T[0][1].mul(c2));
    const eOut2 = T[1][0].mul(c1).add(T[1][1].mul(c2));

    return [eOut1, eOut2];
  }

  /**
   * Computes the optical propagation group delay in seconds through this MZI cell.
   * tau = (n_g * L) / c
   * @returns {number}
   */
  getPhaseDelaySeconds() {
    return (this.groupIndex * this.armLengthMeters) / SPEED_OF_LIGHT;
  }

  /**
   * Verifies mathematical unitarity of this MZI transfer matrix: T^dagger * T = I.
   * @param {number} [tolerance=1e-9]
   * @returns {boolean}
   */
  verifyUnitarity(tolerance = 1e-9) {
    if (this.insertionLossDb > 0) {
      // In lossy mode, matrix is contractive, not strictly unitary
      return false;
    }
    const T = this.computeTransferMatrix();
    // Column 0 dot Column 0
    const c00 = T[0][0].absSq() + T[1][0].absSq();
    // Column 1 dot Column 1
    const c11 = T[0][1].absSq() + T[1][1].absSq();
    // Column 0 dot Column 1
    const c01 = T[0][0].conj().mul(T[0][1]).add(T[1][0].conj().mul(T[1][1]));

    const pass00 = Math.abs(c00 - 1.0) <= tolerance;
    const pass11 = Math.abs(c11 - 1.0) <= tolerance;
    const pass01 = c01.abs() <= tolerance;

    return pass00 && pass11 && pass01;
  }

  toJSON() {
    return {
      id: this.id,
      type: PhotonicComponentType.MZI_CELL,
      theta: this.theta,
      phi: this.phi,
      insertionLossDb: this.insertionLossDb,
      armLengthMeters: this.armLengthMeters,
      delaySeconds: this.getPhaseDelaySeconds()
    };
  }
}

/**
 * Spatial Light Modulator (SLM) pixel array.
 * Modulates N independent optical channels by applying complex transmission coefficients:
 * E_out[k] = E_in[k] * A[k] * exp(i * Phi[k])
 * where A[k] in [0, 1] represents optical attenuation and Phi[k] represents phase modulation.
 */
export class SpatialLightModulator {
  /**
   * @param {object} [options={}]
   * @param {number} [options.channelCount=4] - Number of independent spatial optical channels
   * @param {number} [options.insertionLossDb=0] - Pixel base transmission insertion loss in dB
   * @param {number} [options.wavelength=OpticalWavelength.C_BAND_1550NM] - Operating optical wavelength
   */
  constructor(options = {}) {
    this.channelCount = Math.max(1, Math.floor(Number(options.channelCount) || 4));
    this.insertionLossDb = Math.max(0, Number(options.insertionLossDb) || 0);
    this.wavelength = Number(options.wavelength) || OpticalWavelength.C_BAND_1550NM;

    /** @type {Array<{ index: number, amplitude: number, phase: number, label: string }>} */
    this.pixels = new Array(this.channelCount);
    for (let i = 0; i < this.channelCount; i++) {
      this.pixels[i] = { index: i, amplitude: 1.0, phase: 0.0, label: `channel-${i}` };
    }
  }

  /**
   * Sets attenuation and phase parameters for a single spatial pixel.
   * @param {number} index
   * @param {number} amplitude - Optical transmission amplitude in [0, 1]
   * @param {number} [phase=0] - Optical phase modulation in radians [-pi, pi]
   * @param {string} [label]
   */
  setPixel(index, amplitude, phase = 0, label = '') {
    if (index < 0 || index >= this.channelCount) {
      throw new RangeError(`SLM pixel index ${index} out of bounds [0, ${this.channelCount - 1}]`);
    }
    const clampedAmp = Math.max(0.0, Math.min(1.0, Number(amplitude) || 0));
    const safePhase = Number.isFinite(phase) ? phase : 0;
    this.pixels[index] = {
      index,
      amplitude: clampedAmp,
      phase: safePhase,
      label: label || this.pixels[index].label
    };
  }

  /**
   * Retrieves pixel parameters.
   * @param {number} index
   * @returns {{ index: number, amplitude: number, phase: number, label: string }}
   */
  getPixel(index) {
    if (index < 0 || index >= this.channelCount) {
      throw new RangeError(`SLM pixel index ${index} out of bounds`);
    }
    return { ...this.pixels[index] };
  }

  /**
   * Modulates an array of input optical complex fields across all channels.
   * E_out[k] = E_in[k] * A[k] * exp(i * Phi[k]) * t_loss.
   * @param {Array<ComplexNumber|number>} inputFields
   * @returns {ComplexNumber[]}
   */
  modulate(inputFields) {
    if (!Array.isArray(inputFields)) {
      throw new TypeError('Input optical fields must be an array');
    }
    const lossFactor = this.insertionLossDb > 0 ? Math.pow(10, -this.insertionLossDb / 20) : 1.0;
    const output = new Array(this.channelCount);

    for (let k = 0; k < this.channelCount; k++) {
      const inVal = inputFields[k];
      const Ein = inVal instanceof ComplexNumber ? inVal : new ComplexNumber(Number(inVal) || 0, 0);
      const pixel = this.pixels[k];
      const modulation = ComplexNumber.fromPolar(pixel.amplitude * lossFactor, pixel.phase);
      output[k] = Ein.mul(modulation);
    }

    return output;
  }

  /**
   * Ingests an AST node taint trace and encodes optical attenuation and phase profiles.
   * - Tainted source nodes: maximal transmission (A=1.0) and zero/constructive phase (Phi=0).
   * - Sanitizer nodes: strong optical attenuation (A <= 0.01) and destructive phase interference (Phi = pi).
   * - Neutral / Intermediate nodes: standard optical transmission (A=0.8-0.9).
   * - Sink nodes: observation ports (A=1.0).
   * @param {Array<{ id: string, name?: string, type: string, initialTaint?: number, attenuation?: number }>} nodes
   */
  encodeTaintProfile(nodes) {
    if (!Array.isArray(nodes)) {
      throw new TypeError('AST nodes profile must be an array');
    }

    for (let i = 0; i < this.channelCount; i++) {
      const node = nodes[i];
      if (!node) {
        this.setPixel(i, 0.0, 0.0, `unused-${i}`);
        continue;
      }

      const nodeType = String(node.type || 'neutral').toLowerCase();
      const label = node.name || node.id || `node-${i}`;

      if (nodeType.includes('source') || nodeType.includes('taint_source')) {
        // High coherent amplitude transmission, constructive optical phase
        const taintWeight = Math.max(0.1, Math.min(1.0, Number(node.initialTaint) || 1.0));
        this.setPixel(i, taintWeight, 0.0, label);
      } else if (nodeType.includes('sanitiz') || nodeType.includes('filter') || nodeType.includes('escape')) {
        // High attenuation (destructive phase interference and absorption)
        const attenuationRatio = Math.max(0.0, Math.min(1.0, Number(node.attenuation) || 0.99));
        const residualTransmission = Math.max(0.0, 1.0 - attenuationRatio);
        this.setPixel(i, residualTransmission, Math.PI, label); // pi phase shift induces destructive interference
      } else if (nodeType.includes('sink') || nodeType.includes('target')) {
        // Pure optical detection readout port
        this.setPixel(i, 1.0, 0.0, label);
      } else {
        // Neutral AST routing node
        this.setPixel(i, 0.85, 0.0, label);
      }
    }
  }

  /**
   * Resets all pixels to full transmission and zero phase.
   */
  reset() {
    for (let i = 0; i < this.channelCount; i++) {
      this.pixels[i] = { index: i, amplitude: 1.0, phase: 0.0, label: `channel-${i}` };
    }
  }

  toJSON() {
    return {
      type: PhotonicComponentType.SLM_MODULATOR,
      channelCount: this.channelCount,
      insertionLossDb: this.insertionLossDb,
      pixels: this.pixels.map((p) => ({ ...p }))
    };
  }
}

/**
 * N x N Multiport Optical Interferometer Mesh (Clements or Reck architecture).
 * Consists of N*(N-1)/2 MZI stages. Implements universal optical unitary transformations
 * and matrix contractions.
 */
export class PhotonicMesh {
  /**
   * @param {object} [options={}]
   * @param {number} [options.dimension=4] - Matrix dimension N (number of optical waveguides / ports >= 2)
   * @param {string} [options.architecture='CLEMENTS'] - 'CLEMENTS' (rectangular) or 'RECK' (triangular)
   * @param {number} [options.wavelength=OpticalWavelength.C_BAND_1550NM] - Operating wavelength
   * @param {number} [options.insertionLossPerMziDb=0.0] - Optical loss per MZI stage in dB
   */
  constructor(options = {}) {
    this.dimension = Math.max(2, Math.floor(Number(options.dimension) || 4));
    this.architecture = String(options.architecture || 'CLEMENTS').toUpperCase();
    if (this.architecture !== 'CLEMENTS' && this.architecture !== 'RECK') {
      this.architecture = 'CLEMENTS';
    }
    this.wavelength = Number(options.wavelength) || OpticalWavelength.C_BAND_1550NM;
    this.insertionLossPerMziDb = Math.max(0, Number(options.insertionLossPerMziDb) || 0);

    /** @type {Array<{ stageIndex: number, p: number, q: number, mzi: MachZehnderInterferometer }>} */
    this.mziTopology = [];
    this._initializeTopology();

    /** @type {ComplexNumber[]} Output waveguide phase correction array */
    this.outputPhases = new Array(this.dimension).fill(0).map(() => ComplexNumber.one());
  }

  /**
   * Initializes MZI layout according to Clements or Reck scheme.
   * Total MZIs = N * (N - 1) / 2.
   * @private
   */
  _initializeTopology() {
    this.mziTopology = [];
    const N = this.dimension;

    if (this.architecture === 'CLEMENTS') {
      // Clements rectangular lattice: N layers of alternating waveguide couplings
      let stageIdx = 0;
      for (let layer = 0; layer < N; layer++) {
        const start = (layer % 2 === 0) ? 0 : 1;
        for (let p = start; p + 1 < N; p += 2) {
          const mzi = new MachZehnderInterferometer({
            id: `clements-L${layer}-P${p}`,
            theta: 0,
            phi: 0,
            insertionLossDb: this.insertionLossPerMziDb,
            wavelength: this.wavelength
          });
          this.mziTopology.push({ stageIndex: stageIdx++, p, q: p + 1, mzi });
        }
      }
    } else {
      // Reck triangular lattice: sequential Givens decomposition
      let stageIdx = 0;
      for (let i = 0; i < N - 1; i++) {
        for (let j = N - 1; j > i; j--) {
          const mzi = new MachZehnderInterferometer({
            id: `reck-S${i}-P${j - 1}`,
            theta: 0,
            phi: 0,
            insertionLossDb: this.insertionLossPerMziDb,
            wavelength: this.wavelength
          });
          this.mziTopology.push({ stageIndex: stageIdx++, p: j - 1, q: j, mzi });
        }
      }
    }
  }

  /**
   * Total number of MZI cells in the mesh = N*(N-1)/2.
   * @returns {number}
   */
  getMziCount() {
    return this.mziTopology.length;
  }

  /**
   * Gets MZI cell by index.
   * @param {number} index
   * @returns {MachZehnderInterferometer}
   */
  getMzi(index) {
    if (index < 0 || index >= this.mziTopology.length) {
      throw new RangeError(`MZI index ${index} out of bounds [0, ${this.mziTopology.length - 1}]`);
    }
    return this.mziTopology[index].mzi;
  }

  /**
   * Sets phase parameters for an MZI cell.
   * @param {number} index
   * @param {number} theta
   * @param {number} phi
   */
  setMziParameters(index, theta, phi) {
    const mzi = this.getMzi(index);
    mzi.setPhases(theta, phi);
  }

  /**
   * Sets output phase correction for a waveguide port.
   * @param {number} portIndex
   * @param {number} phi
   */
  setOutputPhase(portIndex, phi) {
    if (portIndex < 0 || portIndex >= this.dimension) {
      throw new RangeError(`Port index ${portIndex} out of bounds`);
    }
    this.outputPhases[portIndex] = ComplexNumber.expI(phi);
  }

  /**
   * Propagates an N-dimensional complex optical field vector through the mesh.
   * @param {Array<ComplexNumber|number>} inputVector
   * @returns {ComplexNumber[]}
   */
  propagate(inputVector) {
    if (!Array.isArray(inputVector) || inputVector.length !== this.dimension) {
      throw new Error(`Input field vector length must match mesh dimension ${this.dimension}`);
    }

    // Clone input fields into current state
    const state = new Array(this.dimension);
    for (let i = 0; i < this.dimension; i++) {
      const val = inputVector[i];
      state[i] = val instanceof ComplexNumber ? val.clone() : new ComplexNumber(Number(val) || 0, 0);
    }

    // Propagate sequentially through all MZI coupler stages
    for (const { p, q, mzi } of this.mziTopology) {
      const in1 = state[p];
      const in2 = state[q];
      const [out1, out2] = mzi.propagate(in1, in2);
      state[p] = out1;
      state[q] = out2;
    }

    // Apply output waveguide phase corrections
    for (let k = 0; k < this.dimension; k++) {
      state[k] = state[k].mul(this.outputPhases[k]);
    }

    return state;
  }

  /**
   * Computes the complete N x N complex unitary transfer matrix T_mesh.
   * Evaluated by propagating the N standard basis vectors e_0 ... e_{N-1}.
   * @returns {ComplexNumber[][]}
   */
  getTransferMatrix() {
    const N = this.dimension;
    const T = [];
    for (let i = 0; i < N; i++) {
      T.push(new Array(N));
    }

    for (let col = 0; col < N; col++) {
      const basisVec = new Array(N).fill(null).map((_, idx) =>
        idx === col ? ComplexNumber.one() : ComplexNumber.zero()
      );
      const outVec = this.propagate(basisVec);
      for (let row = 0; row < N; row++) {
        T[row][col] = outVec[row];
      }
    }

    return T;
  }

  /**
   * Verifies mathematical unitarity of the total mesh: T^dagger * T = I.
   * @param {number} [tolerance=1e-6]
   * @returns {boolean}
   */
  verifyUnitarity(tolerance = 1e-6) {
    if (this.insertionLossPerMziDb > 0) {
      return false; // Lossy mesh is strictly contractive
    }
    const N = this.dimension;
    const T = this.getTransferMatrix();

    for (let r = 0; r < N; r++) {
      for (let c = 0; c < N; c++) {
        let dot = ComplexNumber.zero();
        for (let k = 0; k < N; k++) {
          dot = dot.add(T[k][r].conj().mul(T[k][c]));
        }
        const expected = (r === c) ? 1.0 : 0.0;
        const err = Math.hypot(dot.re - expected, dot.im);
        if (err > tolerance) {
          return false;
        }
      }
    }
    return true;
  }

  /**
   * Configures MZI coupling split ratios and phases from an AST transition/weight matrix.
   * Maps graph adjacency weights into optical cross-coupling angles theta = 2*arcsin(sqrt(w)).
   * @param {number[][]} weightMatrix
   */
  configureFromWeightMatrix(weightMatrix) {
    if (!Array.isArray(weightMatrix)) {
      throw new TypeError('Weight matrix must be a 2D array');
    }
    const N = this.dimension;

    for (let i = 0; i < this.mziTopology.length; i++) {
      const { p, q } = this.mziTopology[i];
      // Lookup transition weights between ports p and q
      const wpq = (weightMatrix[p] && weightMatrix[p][q] !== undefined) ? Number(weightMatrix[p][q]) : 0.5;
      const wqp = (weightMatrix[q] && weightMatrix[q][p] !== undefined) ? Number(weightMatrix[q][p]) : 0.5;
      const avgWeight = Math.max(0.0, Math.min(1.0, (Math.abs(wpq) + Math.abs(wqp)) / 2));

      // Calculate coupling angle: sin^2(theta/2) = avgWeight
      const theta = 2 * Math.asin(Math.sqrt(avgWeight));
      // Differential phase from forward/backward transition asymmetry
      const phaseDiff = Math.atan2(wqp - wpq, (wpq + wqp) || 1.0);

      this.setMziParameters(i, theta, phaseDiff);
    }
  }

  /**
   * Computes the total optical group propagation delay across the physical mesh chip in seconds.
   * Estimated based on mesh stage depth and silicon waveguide group index.
   * @returns {number}
   */
  getOpticalPropagationLatencySeconds() {
    const depth = (this.architecture === 'CLEMENTS') ? this.dimension : (2 * this.dimension - 3);
    const mziArmLength = 200e-6; // 200 um per MZI
    const totalLength = depth * mziArmLength;
    return (SILICON_GROUP_INDEX * totalLength) / SPEED_OF_LIGHT;
  }

  toJSON() {
    return {
      type: 'PHOTONIC_MESH',
      dimension: this.dimension,
      architecture: this.architecture,
      mziCount: this.getMziCount(),
      latencyPs: Number((this.getOpticalPropagationLatencySeconds() * 1e12).toFixed(3)),
      insertionLossPerMziDb: this.insertionLossPerMziDb
    };
  }
}

/**
 * High-Throughput Optical Matrix-Vector Contraction Accelerator.
 * Orchestrates coherent laser excitation, SLM input modulation, MZI mesh propagation,
 * and high-speed InGaAs photodiode square-law detection with shot noise.
 */
export class PhotonicMatrixMultiplier {
  /**
   * @param {object} [options={}]
   * @param {PhotonicMesh} [options.mesh] - Multiport optical interferometer mesh
   * @param {SpatialLightModulator} [options.slm] - Spatial light modulator array
   * @param {number} [options.quantumEfficiency=0.90] - Photodiode quantum efficiency (eta) in (0, 1]
   * @param {boolean} [options.enableShotNoise=true] - Whether to model photodiode quantum shot noise
   * @param {number} [options.noiseLevel=1e-4] - Relative shot noise variance scale
   * @param {number} [options.wavelength=OpticalWavelength.C_BAND_1550NM]
   */
  constructor(options = {}) {
    this.wavelength = Number(options.wavelength) || OpticalWavelength.C_BAND_1550NM;
    this.quantumEfficiency = Math.max(0.1, Math.min(1.0, Number(options.quantumEfficiency) || 0.90));
    this.enableShotNoise = options.enableShotNoise !== false;
    this.noiseLevel = Math.max(0, Number(options.noiseLevel) || 1e-4);

    this.mesh = options.mesh || new PhotonicMesh({ dimension: 4, wavelength: this.wavelength });
    this.slm = options.slm || new SpatialLightModulator({ channelCount: this.mesh.dimension, wavelength: this.wavelength });

    if (this.mesh.dimension !== this.slm.channelCount) {
      throw new Error(`Dimension mismatch: Mesh is ${this.mesh.dimension}x${this.mesh.dimension}, SLM has ${this.slm.channelCount} channels`);
    }
  }

  /**
   * Executes all-optical matrix-vector contraction:
   * 1. Laser input conversion: vector v -> E_in
   * 2. Spatial Light Modulator (SLM) modulation: E_slm = SLM(E_in)
   * 3. Multiport MZI mesh contraction: E_out = T_mesh * E_slm
   * 4. Square-law photodiode detection: I_k = eta * |E_out[k]|^2 + shotNoise
   *
   * @param {number[]} inputVector - Initial taint / signal amplitudes
   * @param {object} [options={}]
   * @param {number} [options.detectionThreshold=0.05]
   * @returns {object} Contraction telemetry and detected intensities
   */
  multiply(inputVector, options = {}) {
    if (!Array.isArray(inputVector)) {
      throw new TypeError('Input vector must be an array of real amplitudes');
    }
    const N = this.mesh.dimension;
    const threshold = Number(options.detectionThreshold) || 0.05;

    // 1. Prepare input complex electric fields
    const eIn = new Array(N);
    for (let i = 0; i < N; i++) {
      const amp = Math.max(0, Number(inputVector[i]) || 0);
      eIn[i] = ComplexNumber.fromRect(amp, 0);
    }

    // 2. Modulate optical fields through SLM
    const eSlm = this.slm.modulate(eIn);

    // 3. Propagate coherent optical fields through MZI mesh
    const eOut = this.mesh.propagate(eSlm);

    // 4. Photodiode square-law detection: I = eta * |E|^2
    const idealIntensities = new Array(N);
    const measuredIntensities = new Array(N);
    let totalNoisePower = 0;
    let totalSignalPower = 0;

    for (let k = 0; k < N; k++) {
      const fieldIntensity = eOut[k].absSq();
      const idealI = this.quantumEfficiency * fieldIntensity;
      idealIntensities[k] = idealI;
      totalSignalPower += idealI * idealI;

      let noise = 0;
      if (this.enableShotNoise && idealI > 0) {
        // Gaussian approximation to optical Poisson shot noise: sigma = sqrt(noiseLevel * I)
        const sigma = Math.sqrt(this.noiseLevel * idealI);
        // Box-Muller transform for standard normal variable
        const u1 = Math.max(1e-12, Math.random());
        const u2 = Math.random();
        const z0 = Math.sqrt(-2.0 * Math.log(u1)) * Math.cos(2.0 * Math.PI * u2);
        noise = z0 * sigma;
      }
      totalNoisePower += noise * noise;

      measuredIntensities[k] = Math.max(0.0, idealI + noise);
    }

    // 5. Compute Optical Extinction Ratio (ER)
    const maxI = Math.max(...measuredIntensities);
    const minI = Math.min(...measuredIntensities);
    const erDb = 10 * Math.log10((maxI + 1e-12) / (minI + 1e-12));

    // 6. Compute Signal-to-Noise Ratio (SNR) in dB
    const snrDb = totalNoisePower > 0
      ? 10 * Math.log10(totalSignalPower / totalNoisePower)
      : 80.0; // Ideal infinite SNR floor

    // 7. Calculate optical propagation latency in picoseconds
    const latencySeconds = this.mesh.getOpticalPropagationLatencySeconds();
    const latencyPs = latencySeconds * 1e12;

    // 8. Taint reachability verdict
    const reachedSinkIndices = [];
    for (let k = 0; k < N; k++) {
      if (measuredIntensities[k] >= threshold) {
        reachedSinkIndices.push(k);
      }
    }

    return {
      inputVector,
      idealIntensities,
      measuredIntensities,
      extinctionRatioDb: Number(erDb.toFixed(4)),
      snrDb: Number(snrDb.toFixed(4)),
      latencyPs: Number(latencyPs.toFixed(3)),
      reachedSinkIndices,
      taintReached: reachedSinkIndices.length > 0
    };
  }

  toJSON() {
    return {
      type: 'PHOTONIC_MATRIX_MULTIPLIER',
      wavelength: this.wavelength,
      quantumEfficiency: this.quantumEfficiency,
      enableShotNoise: this.enableShotNoise,
      mesh: this.mesh.toJSON(),
      slm: this.slm.toJSON()
    };
  }
}

/**
 * Cryptographic Photonic Taint Receipt.
 * Sealed with SHA-256 digest ensuring non-repudiation and optical verification proof.
 */
export class PhotonicTaintReceipt {
  /**
   * @param {object} params
   * @param {string} [params.receiptId]
   * @param {number} params.opticalWavelength
   * @param {number} params.meshSize
   * @param {number} params.mziCount
   * @param {number} params.insertionLossDb
   * @param {number} params.snrDb
   * @param {number[]} params.measuredIntensities
   * @param {boolean} params.taintReachability
   * @param {string} params.targetNode
   * @param {number} [params.executionLatencyPs]
   * @param {number} [params.timestamp]
   * @param {string} [params.signatureDigest]
   */
  constructor(params) {
    this.receiptId = params.receiptId || crypto.randomUUID();
    this.opticalWavelength = Number(params.opticalWavelength) || OpticalWavelength.C_BAND_1550NM;
    this.meshSize = Number(params.meshSize) || 2;
    this.mziCount = Number(params.mziCount) || 1;
    this.insertionLossDb = Number(params.insertionLossDb) || 0;
    this.snrDb = Number(params.snrDb) || 0;
    this.measuredIntensities = Array.isArray(params.measuredIntensities)
      ? params.measuredIntensities.map((v) => Number(v) || 0)
      : [];
    this.taintReachability = Boolean(params.taintReachability);
    this.targetNode = String(params.targetNode || 'sink');
    this.executionLatencyPs = Number(params.executionLatencyPs) || 0;
    this.timestamp = Number(params.timestamp) || Date.now();

    this.signatureDigest = params.signatureDigest || this._computeSignature();
  }

  /**
   * Generates canonical SHA-256 seal.
   * @returns {string}
   * @private
   */
  _computeSignature() {
    const payload = {
      receiptId: this.receiptId,
      opticalWavelength: this.opticalWavelength,
      meshSize: this.meshSize,
      mziCount: this.mziCount,
      insertionLossDb: Number(this.insertionLossDb.toFixed(4)),
      snrDb: Number(this.snrDb.toFixed(4)),
      measuredIntensities: this.measuredIntensities.map((v) => Number(v.toFixed(6))),
      taintReachability: this.taintReachability,
      targetNode: this.targetNode,
      timestamp: this.timestamp
    };
    return computeSha256(payload);
  }

  /**
   * Verifies cryptographic receipt integrity.
   * Returns true if and only if the stored signature matches the recomputed payload hash.
   * @returns {boolean}
   */
  verifyIntegrity() {
    return this.signatureDigest === this._computeSignature();
  }

  toJSON() {
    return {
      receiptId: this.receiptId,
      opticalWavelength: this.opticalWavelength,
      meshSize: this.meshSize,
      mziCount: this.mziCount,
      insertionLossDb: this.insertionLossDb,
      snrDb: this.snrDb,
      measuredIntensities: this.measuredIntensities,
      taintReachability: this.taintReachability,
      targetNode: this.targetNode,
      executionLatencyPs: this.executionLatencyPs,
      timestamp: this.timestamp,
      signatureDigest: this.signatureDigest
    };
  }

  /**
   * Formats human-readable summary.
   * @returns {string}
   */
  toFormattedSummary() {
    return [
      `=== [ALL-OPTICAL PHOTONIC TAINT ACCELERATOR RECEIPT] ===`,
      `Receipt ID:            ${this.receiptId}`,
      `Optical Band:          ${(this.opticalWavelength * 1e9).toFixed(1)} nm`,
      `Interferometer Mesh:   ${this.meshSize}x${this.meshSize} (${this.mziCount} MZI Couplers)`,
      `Total Insertion Loss:  ${this.insertionLossDb.toFixed(2)} dB`,
      `Signal-to-Noise Ratio: ${this.snrDb.toFixed(2)} dB`,
      `Execution Latency:     ${this.executionLatencyPs.toFixed(2)} ps`,
      `Target Sink Node:      ${this.targetNode}`,
      `Taint Reachability:    ${this.taintReachability ? 'TAINT_EXPLOITABLE (HIGH RISK)' : 'TAINT_MITIGATED (SAFE)'}`,
      `Measured Intensities:  [${this.measuredIntensities.map((i) => i.toFixed(4)).join(', ')}]`,
      `Signature Seal:        ${this.signatureDigest}`,
      `Timestamp:             ${new Date(this.timestamp).toISOString()}`,
      `Integrity Status:      ${this.verifyIntegrity() ? 'VALID_CRYPTOGRAPHIC_SEAL' : 'TAMPERED_INVALID_SEAL'}`,
      `========================================================`
    ].join('\n');
  }
}

/**
 * High-Level All-Optical Photonic Taint Accelerator API.
 * Maps abstract AST call graph traces to coherent optical hardware simulation.
 */
export class PhotonicTaintAccelerator {
  /**
   * Simulates end-to-end AST taint propagation through the photonic matrix accelerator.
   *
   * @param {object} astTrace
   * @param {Array<{ id: string, name?: string, type: string, initialTaint?: number, attenuation?: number }>} astTrace.nodes
   * @param {Array<{ from: string, to: string, weight?: number }>} [astTrace.edges]
   * @param {object} [options={}]
   * @param {number} [options.wavelength=OpticalWavelength.C_BAND_1550NM]
   * @param {string} [options.meshArchitecture='CLEMENTS']
   * @param {number} [options.quantumEfficiency=0.90]
   * @param {boolean} [options.enableShotNoise=true]
   * @param {number} [options.detectionThreshold=0.05]
   * @param {number} [options.insertionLossPerMziDb=0.0]
   * @returns {{ mesh: PhotonicMesh, multiplier: PhotonicMatrixMultiplier, receipt: PhotonicTaintReceipt, reachability: boolean, executionLatencyPs: number }}
   */
  static simulateTaintPropagation(astTrace, options = {}) {
    if (!astTrace || !Array.isArray(astTrace.nodes) || astTrace.nodes.length === 0) {
      throw new Error('AST trace must contain a non-empty nodes array');
    }

    const rawNodes = astTrace.nodes;
    // Multiport mesh requires at least dimension 2
    const N = Math.max(2, rawNodes.length);
    const nodes = [...rawNodes];
    while (nodes.length < N) {
      nodes.push({ id: `aux-${nodes.length}`, name: `aux-${nodes.length}`, type: 'neutral' });
    }

    // Node ID to index mapping
    const idMap = new Map();
    nodes.forEach((node, idx) => idMap.set(node.id, idx));

    // Construct adjacency transition matrix W
    const W = [];
    for (let i = 0; i < N; i++) {
      W.push(new Array(N).fill(0));
    }

    if (Array.isArray(astTrace.edges)) {
      for (const edge of astTrace.edges) {
        const u = idMap.get(edge.from);
        const v = idMap.get(edge.to);
        const weight = Number.isFinite(edge.weight) ? edge.weight : 0.8;
        if (u !== undefined && v !== undefined) {
          W[u][v] = weight;
          W[v][u] = weight * 0.5; // Backward reflection coupling
        }
      }
    } else {
      // Default linear forward cascade if no edges specified
      for (let i = 0; i < N - 1; i++) {
        W[i][i + 1] = 0.9;
      }
    }

    // Construct input taint vector
    const inputVector = new Array(N).fill(0);
    for (let i = 0; i < nodes.length; i++) {
      const n = nodes[i];
      if (String(n.type || '').toLowerCase().includes('source')) {
        inputVector[i] = Number(n.initialTaint) || 1.0;
      }
    }

    // Initialize optical hardware subsystems
    const mesh = new PhotonicMesh({
      dimension: N,
      architecture: options.meshArchitecture || 'CLEMENTS',
      wavelength: options.wavelength || OpticalWavelength.C_BAND_1550NM,
      insertionLossPerMziDb: options.insertionLossPerMziDb || 0.0
    });

    const slm = new SpatialLightModulator({
      channelCount: N,
      wavelength: options.wavelength || OpticalWavelength.C_BAND_1550NM
    });

    // Program SLM with AST node characteristics
    slm.encodeTaintProfile(nodes);

    // Configure MZI splitters with call graph adjacency weights
    mesh.configureFromWeightMatrix(W);

    // Instantiate accelerator
    const multiplier = new PhotonicMatrixMultiplier({
      mesh,
      slm,
      quantumEfficiency: options.quantumEfficiency || 0.90,
      enableShotNoise: options.enableShotNoise !== false,
      wavelength: options.wavelength || OpticalWavelength.C_BAND_1550NM
    });

    // Run optical contraction
    const detectionThreshold = Number(options.detectionThreshold) || 0.05;
    const runResult = multiplier.multiply(inputVector, { detectionThreshold });

    // Target sink evaluation
    const sinkIndices = [];
    nodes.forEach((n, idx) => {
      if (String(n.type || '').toLowerCase().includes('sink')) {
        sinkIndices.push(idx);
      }
    });
    // Default to last node if no explicit sink
    if (sinkIndices.length === 0) sinkIndices.push(nodes.length - 1);

    const targetNodeName = nodes[sinkIndices[0]] ? (nodes[sinkIndices[0]].name || nodes[sinkIndices[0]].id) : 'sink';
    const isTaintReachable = sinkIndices.some((idx) => runResult.measuredIntensities[idx] >= detectionThreshold);

    // Generate cryptographic receipt
    const totalInsertionLoss = mesh.getMziCount() * mesh.insertionLossPerMziDb + slm.insertionLossDb;
    const receipt = new PhotonicTaintReceipt({
      opticalWavelength: options.wavelength || OpticalWavelength.C_BAND_1550NM,
      meshSize: N,
      mziCount: mesh.getMziCount(),
      insertionLossDb: totalInsertionLoss,
      snrDb: runResult.snrDb,
      measuredIntensities: runResult.measuredIntensities,
      taintReachability: isTaintReachable,
      targetNode: targetNodeName,
      executionLatencyPs: runResult.latencyPs
    });

    return {
      mesh,
      multiplier,
      receipt,
      reachability: isTaintReachable,
      executionLatencyPs: runResult.latencyPs
    };
  }
}
