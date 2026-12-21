const STORAGE_KEY = 'bluekey.lang';

const COPY = {
  zh: {
    title: 'BlueKey',
    manage: '进入管理',
    flash: 'Web Flasher',
    toggleLabel: 'EN',
    toggleTitle: 'Switch to English',
  },
  en: {
    title: 'BlueKey',
    manage: 'Manage Device',
    flash: 'Web Flasher',
    toggleLabel: '中文',
    toggleTitle: '切换到中文',
  },
};

function detectLocale() {
  try {
    const saved = localStorage.getItem(STORAGE_KEY) || localStorage.getItem('bluekey-flasher-lang');
    if (saved === 'zh' || saved === 'en') return saved;
  } catch {}
  const prefs =
    Array.isArray(navigator.languages) && navigator.languages.length
      ? navigator.languages
      : [navigator.language || 'en'];
  return String(prefs[0] || 'en').toLowerCase().startsWith('zh') ? 'zh' : 'en';
}

let locale = detectLocale();

function render() {
  const dict = COPY[locale];
  document.documentElement.lang = locale === 'zh' ? 'zh-CN' : 'en';
  document.title = dict.title;
  document.querySelectorAll('[data-i18n]').forEach((el) => {
    const val = dict[el.dataset.i18n];
    if (val) el.textContent = val;
  });
  const toggle = document.getElementById('lang-toggle');
  const label = document.getElementById('lang-label');
  if (label) label.textContent = dict.toggleLabel;
  if (toggle) {
    toggle.setAttribute('aria-label', dict.toggleTitle);
    toggle.title = dict.toggleTitle;
  }
}

document.getElementById('lang-toggle')?.addEventListener('click', () => {
  locale = locale === 'zh' ? 'en' : 'zh';
  try {
    localStorage.setItem(STORAGE_KEY, locale);
  } catch {}
  render();
});

render();
