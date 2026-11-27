'use strict';
// Sends the one-time codes through Amazon SES (SESv2) from security@infosprint.io.
// On the EC2 server the AWS credentials come from the instance role; nothing is stored in the app.
const FROM = process.env.OTP_FROM || 'Infosprint Security <security@infosprint.io>';
const REGION = process.env.SES_REGION || process.env.AWS_REGION || 'ap-south-1';

let client;
function sesClient() {
  if (!client) {
    const { SESv2Client } = require('@aws-sdk/client-sesv2');
    client = new SESv2Client({ region: REGION, maxAttempts: 3 });
  }
  return client;
}

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

function render({ code, purpose, minutes, detail, ip }) {
  const what = purpose === 'scan' ? 'scan an AWS account' : purpose === 'reset' ? 'reset your password' : 'sign in';
  const subject = purpose === 'scan' ? 'Your Infosprint Monitoring scan code' : purpose === 'reset' ? 'Your Infosprint Monitoring password reset code' : 'Your Infosprint Monitoring sign-in code';
  const lines = [`Use this code to ${what} in Infosprint Monitoring:`, '', code, '', `It expires in ${minutes} minutes and works once.`];
  if (detail) lines.push('', detail);
  if (ip) lines.push(`Request came from IP address ${ip}.`);
  lines.push('', 'If this was not you, do not share the code and tell the security team right away.');
  const html = `<div style="font-family:Segoe UI,Arial,sans-serif;max-width:480px;margin:auto;padding:24px;color:#0f172a">
<div style="font-weight:700;font-size:16px;color:#4f46e5">Infosprint Monitoring</div>
<p style="font-size:15px">Use this code to ${esc(what)}:</p>
<div style="font-size:34px;letter-spacing:10px;font-weight:700;background:#f1f5fd;border-radius:12px;padding:16px 0;text-align:center">${esc(code)}</div>
<p style="font-size:13px;color:#475569">It expires in ${minutes} minutes and works once.${detail ? `<br>${esc(detail)}` : ''}${ip ? `<br>Request came from IP address ${esc(ip)}.` : ''}</p>
<p style="font-size:13px;color:#b91c1c">If this was not you, do not share the code and tell the security team right away.</p></div>`;
  return { subject, text: lines.join('\n'), html };
}

async function sendCode({ to, code, purpose, minutes, detail, ip }) {
  const msg = render({ code, purpose, minutes, detail, ip });
  // Tests only: write the message to a file instead of calling SES. Ignored unless NODE_ENV=test.
  if (process.env.NODE_ENV === 'test' && process.env.OTP_OUTBOX) {
    require('fs').appendFileSync(process.env.OTP_OUTBOX, `${JSON.stringify({ to, from: FROM, code, subject: msg.subject, purpose })}\n`);
    return;
  }
  const { SendEmailCommand } = require('@aws-sdk/client-sesv2');
  await sesClient().send(new SendEmailCommand({
    FromEmailAddress: FROM,
    Destination: { ToAddresses: [to] },
    Content: { Simple: { Subject: { Data: msg.subject, Charset: 'UTF-8' }, Body: { Text: { Data: msg.text, Charset: 'UTF-8' }, Html: { Data: msg.html, Charset: 'UTF-8' } } } },
  }));
}

module.exports = { sendCode, FROM, REGION, render };
