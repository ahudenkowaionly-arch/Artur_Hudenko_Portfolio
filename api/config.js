import { configured } from '../lib/security.js';
export default function handler(req,res) {
  res.setHeader('Cache-Control','no-store');
  if(req.method!=='GET') {res.setHeader('Allow','GET');return res.status(405).json({error:'Method not allowed'});}
  const ready=configured(process.env);
  return res.status(200).json({ready,siteKey:ready?process.env.TURNSTILE_SITE_KEY:null});
}
