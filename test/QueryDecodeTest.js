'use strict';

// Regression tests for decoding the user-supplied OAuth callback query string in createToken().
// Guards against the percent-decoding DoS issues in decode-uri-component <= 0.5.0
// (GHSA-vcc3-ghjq-m6fr, GHSA-qr28-fpjm-wq7f), which query-string < 9.5 pulled in.

const { describe, it, beforeEach, afterEach } = require('mocha');
const sinon = require('sinon');
const { expect } = require('chai');

const OAuthClient = require('../src/OAuthClient');
const expectedAccessToken = require('./mocks/bearer-token.json');

describe('createToken() callback query decoding', () => {
  let oauthClient;
  let getTokenRequest;

  beforeEach(() => {
    oauthClient = new OAuthClient({
      clientId: 'clientId',
      clientSecret: 'clientSecret',
      environment: 'sandbox',
      redirectUri: 'http://localhost:8000/callback',
    });
    // No network: capture the token request that createToken() builds from the parsed query.
    getTokenRequest = sinon
      .stub(oauthClient, 'getTokenRequest')
      .resolves({ json: { ...expectedAccessToken } });
  });

  afterEach(() => sinon.restore());

  // Returns the authorization code as createToken() decoded it from the callback URL.
  const decodedCode = async (rawCode) => {
    await oauthClient.createToken(
      `http://localhost:8000/callback?state=testState&realmId=123&code=${rawCode}`,
    );
    return getTokenRequest.firstCall.args[0].data.code;
  };

  describe('normal input', () => {
    it("decodes '%25' to '%'", async () => {
      expect(await decodedCode('%25')).to.equal('%');
    });

    it("decodes 'st%C3%A5le' to 'ståle'", async () => {
      expect(await decodedCode('st%C3%A5le')).to.equal('ståle');
    });
  });

  describe('malformed input', () => {
    it("keeps a lone '%' as is", async () => {
      expect(await decodedCode('%')).to.equal('%');
    });

    it("decodes the valid sequence in '%st%C3%A5le%' and keeps the stray '%'s", async () => {
      expect(await decodedCode('%st%C3%A5le%')).to.equal('%ståle%');
    });

    it("decodes a lone BOM '%EF%BB%BF' without throwing", async () => {
      expect(await decodedCode('%EF%BB%BF')).to.equal('﻿');
    });
  });

  describe('DoS guard', () => {
    it('decodes ~2,000 %ab tokens mixed with invalid sequences in well under 100 ms', async () => {
      let raw = '';
      for (let i = 0; i < 2000; i += 1) {
        // '%ab' is not valid UTF-8 on its own; mix in invalid escapes and distinct valid bytes.
        raw += ['%ab', '%zz%', `%${(i % 256).toString(16).padStart(2, '0')}`, '%E0%A4%'][i % 4];
      }

      const start = process.hrtime.bigint();
      const code = await decodedCode(raw);
      const elapsedMs = Number(process.hrtime.bigint() - start) / 1e6;

      expect(code).to.be.a('string').and.not.be.empty;
      expect(elapsedMs).to.be.below(100);
    });
  });
});
