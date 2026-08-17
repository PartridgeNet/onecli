import type { AppDefinition } from "./types";

/**
 * eBay Sell APIs (Inventory, Account, Fulfillment, Marketing, Finances) plus
 * the legacy Trading API (`api.ebay.com/ws/api.dll`).
 *
 * The OAuth grant and scopes below cover both API families — the same user
 * access token authenticates the modern REST APIs and the Trading API. They
 * differ only in how the token is presented on the wire: REST reads
 * `Authorization: Bearer`, Trading reads `X-EBAY-API-IAF-TOKEN`. The gateway
 * injects both headers for `api.ebay.com` (see `apps/gateway/src/apps.rs` →
 * `AuthStrategy::EbayBearerAndIafToken`), so nothing extra is needed here.
 *
 * Standard OAuth 2.0 authorization-code grant, with two eBay-specific quirks
 * handled here:
 *
 *  1. **RuName redirect.** eBay does not accept a raw callback URL as
 *     `redirect_uri`; it accepts a "RuName" (Redirect URL name) — an opaque
 *     string minted in the eBay developer console. The RuName's own config
 *     holds the real "Auth accepted URL", which must be set to this gateway's
 *     callback (`<origin>/v1/apps/ebay/callback`). So `buildAuthUrl` /
 *     `exchangeCode` send the RuName as `redirect_uri`, not the `redirectUri`
 *     the gateway passes in. The RuName is a third BYOC config field.
 *  2. **Basic-auth token exchange.** The token endpoint authenticates the app
 *     with `Authorization: Basic base64(clientId:clientSecret)` rather than
 *     client credentials in the body (same shape as Supabase/Notion).
 *
 * Token refresh is handled autonomously by the gateway (see
 * `apps/gateway/src/apps.rs` → `EBAY_REFRESH`): the access token lives ~2h and
 * the refresh token ~18 months. `exchangeCode` returns `refresh_token` +
 * `expires_at`, which is all the gateway needs to refresh from then on.
 */

const EBAY_SCOPES = [
  "https://api.ebay.com/oauth/api_scope",
  "https://api.ebay.com/oauth/api_scope/sell.inventory",
  "https://api.ebay.com/oauth/api_scope/sell.account",
  "https://api.ebay.com/oauth/api_scope/sell.fulfillment",
  "https://api.ebay.com/oauth/api_scope/sell.marketing",
  "https://api.ebay.com/oauth/api_scope/sell.finances",
  "https://api.ebay.com/oauth/api_scope/commerce.identity.readonly",
];

export const ebay: AppDefinition = {
  id: "ebay",
  name: "eBay",
  icon: "/icons/ebay.svg",
  description: "Listings, inventory, orders, and selling on eBay.",
  connectionMethod: {
    type: "oauth",
    defaultScopes: EBAY_SCOPES,
    permissions: [
      {
        scope: "https://api.ebay.com/oauth/api_scope",
        name: "Basic access",
        description: "Baseline access to public eBay data",
        access: "read",
      },
      {
        scope: "https://api.ebay.com/oauth/api_scope/sell.inventory",
        name: "Inventory & Listings",
        description: "Create, edit, and end listings and inventory items",
        access: "write",
      },
      {
        scope: "https://api.ebay.com/oauth/api_scope/sell.account",
        name: "Account & Policies",
        description: "Business policies, fulfillment/payment/return settings",
        access: "write",
      },
      {
        scope: "https://api.ebay.com/oauth/api_scope/sell.fulfillment",
        name: "Orders & Fulfillment",
        description: "View and manage orders, shipments, and returns",
        access: "write",
      },
      {
        scope: "https://api.ebay.com/oauth/api_scope/sell.marketing",
        name: "Marketing & Promotions",
        description: "Promoted listings, campaigns, and offers",
        access: "write",
      },
      {
        scope: "https://api.ebay.com/oauth/api_scope/sell.finances",
        name: "Finances",
        description: "Payouts, transactions, and financial reports",
        access: "read",
      },
      {
        scope:
          "https://api.ebay.com/oauth/api_scope/commerce.identity.readonly",
        name: "Identity",
        description: "Read the connected account's username and profile",
        access: "read",
      },
    ],
    buildAuthUrl: ({ appCredentials, scopes, state }) => {
      if (!appCredentials.clientId) {
        throw new Error("eBay App ID (client ID) not configured");
      }
      if (!appCredentials.ruName) {
        throw new Error("eBay RuName (redirect URL name) not configured");
      }
      const url = new URL("https://auth.ebay.com/oauth2/authorize");
      url.searchParams.set("client_id", appCredentials.clientId);
      // eBay uses the RuName as redirect_uri, not the raw callback URL.
      url.searchParams.set("redirect_uri", appCredentials.ruName);
      url.searchParams.set("response_type", "code");
      url.searchParams.set("scope", scopes.join(" "));
      url.searchParams.set("state", state);
      url.searchParams.set("prompt", "login");
      return url.toString();
    },
    exchangeCode: async ({ appCredentials, callbackParams }) => {
      if (callbackParams.error) {
        throw new Error(
          callbackParams.error_description ?? callbackParams.error,
        );
      }
      if (!callbackParams.code) {
        throw new Error("eBay callback missing authorization code");
      }
      if (!appCredentials.clientId || !appCredentials.clientSecret) {
        throw new Error("eBay OAuth credentials not configured");
      }
      if (!appCredentials.ruName) {
        throw new Error("eBay RuName not configured");
      }

      const basicAuth = Buffer.from(
        `${appCredentials.clientId}:${appCredentials.clientSecret}`,
      ).toString("base64");

      const tokenRes = await fetch(
        "https://api.ebay.com/identity/v1/oauth2/token",
        {
          method: "POST",
          headers: {
            Authorization: `Basic ${basicAuth}`,
            "Content-Type": "application/x-www-form-urlencoded",
          },
          body: new URLSearchParams({
            grant_type: "authorization_code",
            code: callbackParams.code,
            // Must match the authorize call — eBay's RuName, not the callback URL.
            redirect_uri: appCredentials.ruName,
          }),
        },
      );

      if (!tokenRes.ok) {
        const body = await tokenRes.text().catch(() => "");
        throw new Error(
          `eBay token exchange failed: ${tokenRes.status} ${body || tokenRes.statusText}`,
        );
      }

      const tokenData = (await tokenRes.json()) as {
        access_token?: string;
        refresh_token?: string;
        expires_in?: number;
        refresh_token_expires_in?: number;
        token_type?: string;
        error?: string;
        error_description?: string;
      };

      if (tokenData.error || !tokenData.access_token) {
        throw new Error(
          tokenData.error_description ?? "Failed to exchange code for token",
        );
      }

      const expiresAt = tokenData.expires_in
        ? Math.floor(Date.now() / 1000) + tokenData.expires_in
        : undefined;

      const credentials: Record<string, unknown> = {
        access_token: tokenData.access_token,
        refresh_token: tokenData.refresh_token,
        token_type: tokenData.token_type,
        expires_at: expiresAt,
      };

      // Best-effort account identity for the connection label. Requires the
      // commerce.identity.readonly scope; ignore failures.
      let metadata: Record<string, unknown> | undefined;
      try {
        const userRes = await fetch(
          "https://apiz.ebay.com/commerce/identity/v1/user/",
          { headers: { Authorization: `Bearer ${tokenData.access_token}` } },
        );
        if (userRes.ok) {
          const user = (await userRes.json()) as {
            username?: string;
            accountType?: string;
            registrationMarketplaceId?: string;
          };
          metadata = {
            username: user.username,
            name: user.username,
            accountType: user.accountType,
            marketplace: user.registrationMarketplaceId,
          };
        }
      } catch {
        // Identity fetch failed — continue without metadata.
      }

      return { credentials, scopes: EBAY_SCOPES, metadata };
    },
  },
  available: true,
  labelHint: 'e.g. "family-account-1"',
  configurable: {
    hint: "Create a production keyset and a RuName at developer.ebay.com. App ID = client ID, Cert ID = client secret. Set the RuName's 'Auth accepted URL' to <gateway>/v1/apps/ebay/callback.",
    fields: [
      {
        name: "clientId",
        label: "App ID (Client ID)",
        placeholder: "YourApp-xxxxxxx-PRD-xxxxxxxxx-xxxxxxxx",
      },
      {
        name: "clientSecret",
        label: "Cert ID (Client Secret)",
        placeholder: "PRD-xxxxxxxxxxxx-xxxx-xxxx-xxxx-xxxx",
        secret: true,
      },
      {
        name: "ruName",
        label: "RuName (Redirect URL name)",
        placeholder: "Your_Name-YourApp-xxxxx-xxxxxxxxx",
      },
    ],
    envDefaults: {
      clientId: "EBAY_CLIENT_ID",
      clientSecret: "EBAY_CLIENT_SECRET",
      ruName: "EBAY_RUNAME",
    },
  },
};
