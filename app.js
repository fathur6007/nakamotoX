/* app.js — UI controller untuk ChaCha20 Mockup */

const $ = id => document.getElementById(id);

/* ===== Tab Navigation ===== */
const panels = { encrypt: $('panel-encrypt'), decrypt: $('panel-decrypt'), about: $('panel-about') };
const navLinks = { encrypt: $('nav-encrypt'), decrypt: $('nav-decrypt'), about: $('nav-about') };

function showTab(tab) {
  Object.values(panels).forEach(p => p.classList.add('hidden'));
  Object.values(navLinks).forEach(l => l.classList.remove('active'));
  panels[tab].classList.remove('hidden');
  navLinks[tab].classList.add('active');
}

$('nav-encrypt').addEventListener('click', e => { e.preventDefault(); showTab('encrypt'); });
$('nav-decrypt').addEventListener('click', e => { e.preventDefault(); showTab('decrypt'); });
$('nav-about').addEventListener('click', e => { e.preventDefault(); showTab('about'); });

/* ===== Key/Nonce Generator ===== */
$('gen-key-btn').addEventListener('click', () => {
  $('enc-key').value = ChaCha20.randomHex(32);
  animateInput($('enc-key'));
});

$('gen-nonce-btn').addEventListener('click', () => {
  $('enc-nonce').value = ChaCha20.randomHex(12);
  animateInput($('enc-nonce'));
});

function animateInput(el) {
  el.style.transition = 'box-shadow 0.15s';
  el.style.boxShadow = '0 0 0 3px rgba(99,179,237,0.3)';
  setTimeout(() => { el.style.boxShadow = ''; }, 500);
}

/* ===== Validation ===== */
function validate(keyHex, nonceHex, text, isEncrypt) {
  if (keyHex.length !== 64 || !/^[0-9a-fA-F]+$/.test(keyHex)) {
    return 'Kunci harus 64 karakter hex yang valid (32 byte).';
  }
  if (nonceHex.length !== 24 || !/^[0-9a-fA-F]+$/.test(nonceHex)) {
    return 'Nonce harus 24 karakter hex yang valid (12 byte).';
  }
  if (!text.trim()) return isEncrypt ? 'Plaintext tidak boleh kosong.' : 'Ciphertext tidak boleh kosong.';
  if (!isEncrypt && !/^[0-9a-fA-F\s]+$/.test(text)) return 'Ciphertext harus berupa string hex.';
  return null;
}

/* ===== Encrypt ===== */
$('encrypt-btn').addEventListener('click', () => {
  const keyHex   = $('enc-key').value.trim();
  const nonceHex = $('enc-nonce').value.trim();
  const counter  = parseInt($('enc-counter').value) || 0;
  const plain    = $('enc-plain').value;

  const err = validate(keyHex, nonceHex, plain, true);
  if (err) { showToast('⚠️ ' + err, true); return; }

  try {
    const cipher = ChaCha20.encrypt(keyHex, nonceHex, counter, plain);
    $('enc-output').textContent = cipher;
    $('enc-info').textContent =
      `Panjang plaintext: ${plain.length} karakter | `
      + `Panjang ciphertext: ${cipher.length / 2} byte | `
      + `Blok keystream: ${Math.ceil(plain.length / 64)} blok`;

    const wrap = $('enc-output-wrap');
    wrap.style.display = 'flex';
    wrap.scrollIntoView({ behavior: 'smooth', block: 'nearest' });

    // Auto-fill decrypt tab
    $('dec-key').value    = keyHex;
    $('dec-nonce').value  = nonceHex;
    $('dec-counter').value = counter;

    showToast('✅ Enkripsi berhasil!');
  } catch (e) {
    showToast('❌ Error: ' + e.message, true);
  }
});

/* ===== Decrypt ===== */
$('decrypt-btn').addEventListener('click', () => {
  const keyHex   = $('dec-key').value.trim();
  const nonceHex = $('dec-nonce').value.trim();
  const counter  = parseInt($('dec-counter').value) || 0;
  const cipher   = $('dec-cipher').value.replace(/\s/g, '');

  const err = validate(keyHex, nonceHex, cipher, false);
  if (err) { showToast('⚠️ ' + err, true); return; }

  try {
    const plain = ChaCha20.decrypt(keyHex, nonceHex, counter, cipher);
    $('dec-output').textContent = plain;
    const wrap = $('dec-output-wrap');
    wrap.style.display = 'flex';
    wrap.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    showToast('✅ Dekripsi berhasil!');
  } catch (e) {
    showToast('❌ Error: ' + e.message, true);
  }
});

/* ===== Clear ===== */
$('enc-clear-btn').addEventListener('click', () => {
  $('enc-key').value = $('enc-nonce').value = $('enc-plain').value = '';
  $('enc-counter').value = 0;
  $('enc-output-wrap').style.display = 'none';
});

$('dec-clear-btn').addEventListener('click', () => {
  $('dec-key').value = $('dec-nonce').value = $('dec-cipher').value = '';
  $('dec-counter').value = 0;
  $('dec-output-wrap').style.display = 'none';
});

/* ===== Copy ===== */
function copyToClipboard(text) {
  navigator.clipboard.writeText(text).then(() => showToast('📋 Disalin ke clipboard!'));
}

$('copy-enc-btn').addEventListener('click', () => copyToClipboard($('enc-output').textContent));
$('copy-dec-btn').addEventListener('click', () => copyToClipboard($('dec-output').textContent));

/* ===== Toast ===== */
let toastTimer;
function showToast(msg, isError = false) {
  const t = $('toast');
  t.textContent = msg;
  t.style.color = isError ? 'var(--danger)' : 'var(--accent)';
  t.style.borderColor = isError ? 'rgba(252,129,129,0.3)' : 'var(--border-accent)';
  t.classList.remove('hidden');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.add('hidden'), 2800);
}

/* ===== Demo on load ===== */
window.addEventListener('DOMContentLoaded', () => {
  $('enc-key').value   = ChaCha20.randomHex(32);
  $('enc-nonce').value = ChaCha20.randomHex(12);
  $('enc-plain').value = 'Halo! Ini adalah pesan rahasia yang dienkripsi dengan ChaCha20. 🔐';
});
