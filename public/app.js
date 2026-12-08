const clock = document.querySelector('#london-time');
// Keep the form inside the visible phone screen when the keyboard opens.
// Leave pinch zoom alone; visitors can still enlarge the page normally.
function fitPhoneViewport() {
  const viewport = window.visualViewport;
  if (viewport && viewport.scale !== 1) return;
  document.documentElement.style.setProperty('--phone-height', `${Math.round(viewport?.height || window.innerHeight)}px`);
}
fitPhoneViewport();
window.visualViewport?.addEventListener('resize', fitPhoneViewport);
window.addEventListener('resize', fitPhoneViewport);
const formatter = new Intl.DateTimeFormat('en-GB', { timeZone:'Europe/London', hour:'2-digit', minute:'2-digit', second:'2-digit', hourCycle:'h23' });
let clockOffset = 0;
function updateClock() { const now = new Date(Date.now() + clockOffset); clock.textContent = formatter.format(now); clock.dateTime = now.toISOString(); }
updateClock();
setInterval(updateClock, 1000);
async function syncClock() {
  const start = Date.now();
  try {
    const response = await fetch('/api/time', { cache:'no-store', signal:AbortSignal.timeout(5000) });
    const { now } = await response.json();
    if (response.ok && Number.isFinite(now)) clockOffset = now - (start + Date.now()) / 2;
  } catch { /* Use the local clock when offline. */ }
  updateClock();
}
syncClock();
setInterval(syncClock, 300000);
document.addEventListener('visibilitychange', () => { if (!document.hidden) syncClock(); });
const openButton = document.querySelector('#open-form');
const form = document.querySelector('#invitation-form');
const email = document.querySelector('#email');
const submit = document.querySelector('#submit');
const status = document.querySelector('#form-status');
let token = '', widget, setupPromise;
let busy = false, ready = false;
function message(text) { status.textContent = text; }
async function setupVerification() {
  submit.disabled = true;
  const response = await fetch('/api/config', { cache:'no-store', signal:AbortSignal.timeout(8000) });
  const config = await response.json();
  if (!response.ok || !config.ready || !config.siteKey) throw new Error('unavailable');
  if (!window.turnstile) {
    await new Promise((resolve, reject) => {
      const script = document.createElement('script');
      script.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
      script.async = true;
      const timer = setTimeout(() => reject(new Error('verification timeout')), 12000);
      script.onload = () => { clearTimeout(timer); resolve(); };
      script.onerror = () => { clearTimeout(timer); reject(new Error('verification blocked')); };
      document.head.append(script);
    });
  }
  widget = window.turnstile.render('#verification', {
    sitekey:config.siteKey, action:'invitation', theme:'light', appearance:'interaction-only',
    callback(value) { token=value; ready=true; submit.disabled=busy; },
    'expired-callback'() { token=''; ready=false; submit.disabled=true; window.turnstile.reset(widget); },
    'error-callback'() { token=''; ready=false; submit.disabled=false; }
  });
}
function openForm() {
  if (!form.hidden) return;
  openButton.setAttribute('aria-expanded','true'); openButton.hidden=true; form.hidden=false;
  document.querySelector('#form-details').hidden=false; email.focus({preventScroll:true});
  setupPromise = setupVerification().catch(() => { ready=false; submit.disabled=false; });
}
openButton.addEventListener('click', openForm);
// Desktop visitors can type into the blinking caret immediately.
// Touch devices retain the deliberate tap, without opening their keyboard on arrival.
if (window.matchMedia('(min-width: 601px) and (hover: hover) and (pointer: fine)').matches) {
  email.placeholder='';
  const updateArrow = () => { submit.hidden=!email.value; };
  email.addEventListener('input', updateArrow);
  updateArrow();
  openForm();
}
form.addEventListener('submit', async event => {
  event.preventDefault();
  if (busy || !form.reportValidity()) return;
  await setupPromise;
  if (busy) return;
  if (!ready || !token) { message('Not sent. Please try later.'); return; }
  busy=true; submit.disabled=true; email.readOnly=true; message('Sending…');
  try {
    const response = await fetch('/api/signup', {
      method:'POST', headers:{'Content-Type':'application/json'},
      body:JSON.stringify({ email:email.value.trim(), token, website:form.elements.website.value }),
      signal:AbortSignal.timeout(25000)
    });
    const result = await response.json();
    if (response.ok && result.ok) {
      form.hidden=true;
      document.querySelector('#signup-label').textContent='Thank You. Your Invitation Has Been Requested.';
      message(''); window.turnstile.remove(widget); return;
    }
    if (response.status===429) message('Too many requests. Please try again later.');
    else if (response.status===400) message('Please check your email address and try again.');
    else if (response.status===422) message('Please enter a valid email address.');
    else if (response.status===409) message('We could not verify this address. Please retry or use another email.');
    else if (response.status===403) message('Verification expired. Please try again.');
    else message('Your request could not be sent. Please try again later.');
  } catch { message('Could not connect. Please check your connection and try again.'); }
  finally { busy=false; email.readOnly=false; token=''; ready=false; if (!form.hidden) window.turnstile.reset(widget); }
});
