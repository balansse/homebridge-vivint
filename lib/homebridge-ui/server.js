'use strict';
/* eslint-disable no-console */
// Server side of the plugin's custom config UI (run by homebridge-config-ui-x).
// Copied to dist/homebridge-ui/server.js at build time, hence the ../../lib path.
// @homebridge/plugin-ui-utils 2.x is ESM-only, so it is loaded with a dynamic import.

const { VivintMFA } = require('../../lib/vivint_mfa');
const { VivintOAuthLogin } = require('../../lib/vivint_oauth');

async function main() {
  const { HomebridgePluginUiServer, RequestError } = await import('@homebridge/plugin-ui-utils');

  class PluginUiServer extends HomebridgePluginUiServer {
    constructor() {
      super();
      // Login state for the 2FA round trip of the current UI session
      this.authMethod = 'legacy';
      this.vivintMfa = new VivintMFA();
      this.vivintOAuth = new VivintOAuthLogin();
      this.cookie = '';

      this.onRequest('/send-code', (payload) => this.generateCode(payload));
      this.onRequest('/token', (payload) => this.generateToken(payload));
      this.ready();
    }

    async generateCode({ email, password, authMethod = 'legacy' }) {
      this.authMethod = authMethod === 'oauth' ? 'oauth' : 'legacy';
      console.log(`Logging in to Vivint (${this.authMethod})`);
      try {
        if (this.authMethod === 'oauth') {
          this.vivintOAuth = new VivintOAuthLogin();
          const refreshToken = await this.vivintOAuth.login(email, password);
          if (this.vivintOAuth.using2fa) {
            return { codePrompt: this.vivintOAuth.promptFor2fa, authMethod: 'oauth' };
          }
          return { refreshToken, authMethod: 'oauth' };
        }
        this.vivintMfa = new VivintMFA();
        this.cookie = await this.vivintMfa.MFALogin(email, password);
        if (this.vivintMfa.using2fa) {
          return { codePrompt: this.vivintMfa.promptFor2fa, authMethod: 'legacy' };
        }
        // If we get here, 2fa was not required.
        return { refreshToken: this.cookie, authMethod: 'legacy' };
      } catch (e) {
        console.error(e.message);
        throw new RequestError(e.message, { message: e.message });
      }
    }

    async generateToken({ code }) {
      console.log(`Validating 2FA code (${this.authMethod})`);
      try {
        if (this.authMethod === 'oauth') {
          const { refreshToken } = await this.vivintOAuth.validateCode(code);
          return { refreshToken, authMethod: 'oauth' };
        }
        await this.vivintMfa.MFAValidateCode(this.cookie, code);
        return { refreshToken: this.cookie, authMethod: 'legacy' };
      } catch (e) {
        console.error(e.message);
        const userMessage = e.message && e.message.includes('Cloudflare')
          ? e.message
          : 'Please check the code and try again';
        throw new RequestError(userMessage, { message: e.message });
      }
    }
  }

  return new PluginUiServer();
}

main().catch((err) => {
  console.error('Failed to start Vivint config UI server:', err && err.message);
  process.exit(1);
});
