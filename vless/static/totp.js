// Fixed QR Model 2, version 6-L. Encodes the local TOTP enrollment only.
// Two 68-byte data blocks and 18 parity bytes per block fit every valid username.
const totpMatrix = (() => {
  "use strict";
  const size = 41;
  function multiply(a, b) {
    let v = 0;
    for (; b; b >>>= 1) {
      if (b & 1) v ^= a;
      a = (a << 1) ^ ((a >>> 7) * 0x11d);
    }
    return v;
  }
  // Reed-Solomon generator over GF(256), roots alpha^0 through alpha^17.
  const generator = [1];
  for (let i=0, root=1; i<18; i++, root=multiply(root, 2)) {
    generator.push(0);
    for (let j=i+1; j>0; j--) generator[j] ^= multiply(generator[j-1], root);
  }
  function parity(block) {
    const rest = new Uint8Array(18);
    for (const byte of block) {
      const leading = byte ^ rest[0];
      rest.copyWithin(0, 1);
      rest[17] = 0;
      for (let i=0; i<rest.length; i++) rest[i] ^= multiply(generator[i+1], leading);
    }
    return rest;
  }
  function payload(uri) {
    const bytes = new TextEncoder().encode(uri);
    if (bytes.length > 134) throw Error("TOTP");
    // 4-bit byte mode, 8-bit length, bytes and a 4-bit terminator.
    const data = new Uint8Array(136);
    data[0] = 0x40 | (bytes.length >>> 4);
    data[1] = bytes.length << 4;
    for (let i=0; i<bytes.length; i++) {
      data[1+i] |= bytes[i] >>> 4;
      data[2+i] = bytes[i] << 4;
    }
    for (let i=bytes.length+2; i<data.length; i++) data[i] = (i-bytes.length)%2 ? 0x11 : 0xec;
    const blocks = [data.subarray(0,68), data.subarray(68)];
    const stream = [];
    for (const pair of [blocks, blocks.map(parity)]) {
      for (let i=0; i<pair[0].length; i++) for (const part of pair) {
        for (let bit=7; bit>=0; bit--) stream.push((part[i] >>> bit) & 1);
      }
    }
    return stream.concat([0,0,0,0,0,0,0]);
  }
  function layout(mask) {
    const grid = Array.from({length:size}, () => new Int8Array(size).fill(-1));
    for (let i=8; i<size-8; i++) grid[i][6] = grid[6][i] = 1 - i%2;
    for (const [cx,cy] of [[3,3],[size-4,3],[3,size-4],[34,34]]) {
      const align = cx === 34;
      const r = align ? 2 : 4;
      for (let y=Math.max(0,cy-r); y<=Math.min(cy+r,size-1); y++) {
        for (let x=Math.max(0,cx-r); x<=Math.min(cx+r,size-1); x++) {
          const d = Math.max(Math.abs(x-cx), Math.abs(y-cy));
          grid[y][x] = Number(align ? d !== 1 : d !== 2 && d !== 4);
        }
      }
    }
    // BCH(15,5) format data, correction level L, placed in both copies.
    const info = 8 | mask;
    let rem = info << 10;
    for (let i=14; i>=10; i--) if (rem & (1 << i)) rem ^= 0x537 << (i-10);
    const word = ((info << 10) | rem) ^ 0x5412;
    for (let i=0; i<15; i++) {
      const bit = (word >>> i) & 1;
      if (i<8) grid[i<6 ? i : i+1][8] = grid[8][size-1-i] = bit;
      else grid[8][i===8 ? 7 : 14-i] = grid[size-15+i][8] = bit;
    }
    grid[size-8][8] = 1;
    return grid;
  }
  const masks = [
    (x,y) => (x+y)%2,
    (x,y) => y%2,
    x => x%3,
    (x,y) => (x+y)%3,
    (x,y) => (Math.floor(y/2)+Math.floor(x/3))%2,
    (x,y) => (x*y)%2+(x*y)%3,
    (x,y) => ((x*y)%2+(x*y)%3)%2,
    (x,y) => ((x+y)%2+(x*y)%3)%2
  ];
  function build(bits, mask) {
    const grid = layout(mask);
    let offset = 0, up = true;
    for (let right=size-1; right>0; right-=2, up=!up) {
      if (right===6) right--; // timing column
      for (let i=0; i<size; i++) {
        const y = up ? size-1-i : i;
        for (let x=right; x>=right-1; x--) {
          if (grid[y][x] === -1) grid[y][x] = bits[offset++] ^ Number(masks[mask](x,y) === 0);
        }
      }
    }
    if (offset !== bits.length) throw Error("QR");
    return grid;
  }
  function penalty(grid) {
    let score = 0, dark = 0;
    function scan(line) {
      let run = 0, previous = -1, windowBits = 0, length = 0;
      for (const value of line) {
        run = previous === value ? run+1 : 1;
        previous = value;
        if (run >= 5) score += run === 5 ? 3 : 1;
        windowBits = ((windowBits << 1) | value) & 0x7ff;
        if (++length >= 11 && (windowBits === 0x05d || windowBits === 0x5d0)) score += 40;
      }
    }
    for (let y=0; y<size; y++) {
      scan(grid[y]);
      scan(grid.map(row => row[y]));
      for (let x=0; x<size; x++) {
        const v = grid[y][x];
        dark += v;
        if (x && y && v === grid[y][x-1] && v === grid[y-1][x] && v === grid[y-1][x-1]) score += 3;
      }
    }
    return score + 10 * Math.floor(Math.abs(20*dark/(size*size) - 10));
  }
  return (user, secret) => {
    if (typeof user !== "string" || !/^[a-z][a-z0-9_-]{0,30}$/.test(user) ||
        typeof secret !== "string" || !/^[A-Z2-7]{32}$/.test(secret)) throw Error("TOTP");
    const bits = payload("otpauth://totp/UDR-VLESS:" + user + "?secret=" + secret + "&issuer=UDR-VLESS");
    let best, lowest = Infinity;
    for (let i=0; i<masks.length; i++) {
      const grid = build(bits, i), score = penalty(grid);
      if (score < lowest) { best = grid; lowest = score; }
    }
    return best;
  };
})();
