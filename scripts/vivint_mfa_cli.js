#!/usr/bin/env node
// Interactive helper that logs in to Vivint (with 2FA if enabled) and prints the refresh
// token to put in the plugin config. Run with `npm run mfa` (or `npm run mfa -- --oauth`).

const readline = require('readline');
const { VivintMFA } = require('../lib/vivint_mfa');
const { VivintOAuthLogin } = require('../lib/vivint_oauth');

function askQuestion(query, { hidden = false } = {}) {
  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout,
    terminal: true,
  });

  if (hidden) {
    // Echo '*' instead of the typed characters
    rl._writeToOutput = function (text) {
      if (text.includes(query)) rl.output.write(query);
      else if (text === '\r\n' || text === '\n') rl.output.write(text);
      else rl.output.write('*'.repeat(text.length));
    };
  }

  return new Promise((resolve) => rl.question(query, (ans) => {
    rl.close();
    if (hidden) process.stdout.write('\n');
    resolve(ans.trim());
  }));
}

async function resolveAuthMethod(argv) {
  if (argv.includes('--oauth')) return 'oauth';
  if (argv.includes('--legacy')) return 'legacy';
  const answer = await askQuestion('Use OAuth login (required for garage doors & authenticator-app 2FA)? [y/N]: ');
  return /^y(es)?$/i.test(answer) ? 'oauth' : 'legacy';
}

const run = async () => {
  const authMethod = await resolveAuthMethod(process.argv.slice(2));
  const email = await askQuestion('Please enter your Vivint login email: ');
  const password = await askQuestion('Please enter your Vivint login password: ', { hidden: true });

  if (authMethod === 'oauth') {
    const oauth = new VivintOAuthLogin();
    let refreshToken = await oauth.login(email, password);

    if (oauth.using2fa) {
      const code = await askQuestion(`${oauth.promptFor2fa}: `);
      const result = await oauth.validateCode(code);
      refreshToken = result.refreshToken;
    } else {
      console.log('MFA is not needed for this account.');
    }

    console.log('\nAdd both of these fields to your Vivint platform config in config.json:');
    console.log('  "authMethod": "oauth",');
    console.log('  "refreshToken": "' + refreshToken + '"');
    console.log('\nNote: Vivint OAuth refresh tokens are single-use. The plugin persists rotated tokens automatically; do not reuse this token in another instance.\n');
    return;
  }

  const mfa = new VivintMFA();
  const refreshToken = await mfa.MFALogin(email, password);

  if (mfa.using2fa) {
    const code = await askQuestion('Please enter the MFA code sent to you via SMS or email: ');
    await mfa.MFAValidateCode(refreshToken, code);
  } else {
    console.log('MFA is not needed for this account.');
  }

  console.log('\nPlease use refreshToken: ' + refreshToken + '\n');
};

run().catch((error) => {
  console.error('Error: ' + error.message);
  process.exitCode = 1;
});
