/* Runs fully in the browser: strength estimate and secure password generator. */
(function () {
  const COMMON = ['123456','password','12345678','qwerty','123456789','12345','1234','111111','letmein','dragon',
    'admin','welcome','login','passw0rd','password1','password123','abc123','iloveyou','monkey','football',
    'sunshine','master','shadow','princess','qwertyuiop','admin123','123123','000000','1q2w3e4r','superman'];
  const ROWS = ['qwertyuiop','asdfghjkl','zxcvbnm','1234567890'];
  const LEET = {'@':'a','4':'a','3':'e','1':'i','!':'i','0':'o','$':'s','5':'s','7':'t'};
  const WORDS = ('river lamp tiger cloud maple orbit piano ember coral harbor falcon quartz meadow lantern glacier '
    + 'copper velvet thunder cactus pebble saffron comet willow anchor marble sparrow ginger harvest jungle kettle '
    + 'mango nebula oyster pepper rocket summit timber violet walnut yonder zephyr bamboo candle dragon forest island '
    + 'cobalt dune echo fjord galaxy horizon indigo jade koala lotus mist nova opal prism quill ripple sierra tundra').split(' ');

  function rnd(n) {            // unbiased secure random integer in [0, n)
    const a = new Uint32Array(1), lim = Math.floor(0x100000000 / n) * n;
    do { crypto.getRandomValues(a); } while (a[0] >= lim);
    return a[0] % n;
  }
  function shuffle(arr) { for (let i = arr.length - 1; i > 0; i--) { const j = rnd(i + 1); [arr[i], arr[j]] = [arr[j], arr[i]]; } return arr; }

  window.localStrength = function (pw) {
    if (!pw) return null;
    let pool = 0;
    if (/[a-z]/.test(pw)) pool += 26; if (/[A-Z]/.test(pw)) pool += 26;
    if (/[0-9]/.test(pw)) pool += 10; if (/[^a-zA-Z0-9]/.test(pw)) pool += 33;
    const bits = pw.length * Math.log2(pool || 1), low = pw.toLowerCase(), issues = [];
    let pen = 0;
    if (pw.length < 8) { pen += 10; issues.push('Too short'); }
    if (/(.)\1{2,}/.test(pw)) { pen += 8; issues.push('Repeated characters'); }
    for (let i = 0; i + 4 <= low.length; i++) {
      const c = low.slice(i, i + 4), d = [1, 2, 3].map(k => c.charCodeAt(k) - c.charCodeAt(k - 1));
      if (d.every(x => x === 1) || d.every(x => x === -1)) { pen += 10; issues.push('Sequence'); break; }
    }
    for (let i = 0; i + 4 <= low.length; i++) {
      const c = low.slice(i, i + 4), r = [...c].reverse().join('');
      if (ROWS.some(row => row.includes(c) || row.includes(r))) { pen += 12; issues.push('Keyboard walk'); break; }
    }
    if (/(19|20)\d{2}/.test(pw)) { pen += 6; issues.push('Year'); }
    if (/^\d+$/.test(pw)) { pen += 8; issues.push('Digits only'); }
    else if (/^[a-zA-Z]+$/.test(pw)) { pen += 4; issues.push('Letters only'); }
    const plain = [...low].map(ch => LEET[ch] || ch).join('');
    const listed = COMMON.includes(low) || COMMON.includes(plain);
    if (listed) issues.push('Common password');
    const eff = Math.max(0, bits - pen);
    let score = Math.min(100, Math.floor(eff));
    if (listed) score = Math.min(score, 10);
    return { score, bits: Math.round(bits * 10) / 10, issues, listed,
             label: score < 40 ? 'Weak' : score < 70 ? 'Medium' : 'Strong' };
  };

  window.makePassword = function (len, o) {
    o = Object.assign({ lower: true, upper: true, digits: true, symbols: true, clear: false }, o || {});
    let sets = { lower: 'abcdefghijklmnopqrstuvwxyz', upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
                 digits: '0123456789', symbols: '!@#$%^&*?-_+=' };
    const pools = [];
    for (const k in sets) if (o[k]) pools.push(o.clear ? sets[k].replace(/[Il1O0o]/g, '') : sets[k]);
    if (!pools.length) return '';
    len = Math.max(len, pools.length);
    const all = pools.join(''), out = pools.map(p => p[rnd(p.length)]);
    while (out.length < len) out.push(all[rnd(all.length)]);
    return shuffle(out).join('');
  };

  window.makePassphrase = function (count, sep, withNumber) {
    const w = []; for (let i = 0; i < count; i++) { const x = WORDS[rnd(WORDS.length)]; w.push(x[0].toUpperCase() + x.slice(1)); }
    return w.join(sep) + (withNumber ? sep + (10 + rnd(90)) : '');
  };

  window.crackText = function (bits) {
    const s = Math.pow(2, Math.min(bits, 1000)) / 2 / 1e10;
    if (s < 1) return 'instantly';
    const y = s / 31536000;
    if (y > 1e9) return 'more than a billion years';
    for (const [n, z] of [['year', 31536000], ['day', 86400], ['hour', 3600], ['minute', 60]])
      if (s >= z) { const v = Math.floor(s / z); return v.toLocaleString() + ' ' + n + (v !== 1 ? 's' : ''); }
    return Math.floor(s) + ' seconds';
  };
})();
