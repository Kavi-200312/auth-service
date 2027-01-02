/// <reference lib="dom" />
import type { NestExpressApplication } from '@nestjs/platform-express';
import { DocumentBuilder, SwaggerModule } from '@nestjs/swagger';
import type { OpenAPIObject, OperationObject, SecurityRequirementObject } from '@nestjs/swagger';
import { apiReference } from '@scalar/nestjs-api-reference';
import { randomBytes } from 'node:crypto';
import { join } from 'node:path';
import type { Express } from 'express';
import helmet from 'helmet';
import { cleanupOpenApiDoc } from 'nestjs-zod';
import { COOKIE_NAMES, HEADER_NAMES } from './common/constants/auth.constants';

const START_HERE = `## Try a browser session

Select an API box to open its endpoint, then choose **Test Request**. Routes use the **/api/v1** prefix. Clicking a box never sends a request.

[![Registration and sign-in](/docs/flows/session.svg)](/docs/flows/session.svg)

1. Select **Register** and open **Test Request**. Edit the example email and send it once. Already registered? Choose **Resend verification** instead.
2. In local development open [Mailpit](http://localhost:8025). Copy the value after **?token=** from the link into **Verify email**. Expect **verified** to be true.
3. **Log in** with the same email and password. Call **GET /api/v1/users/me** to check your identity and permissions.
4. For **refresh**, add **X-CSRF-Token** under Headers using the login response's **csrfToken**. Send no body. Copy the new csrfToken into the header before **logout**.

**Cookie check** — Chrome sends HttpOnly cookies automatically even if Scalar shows “No cookies”. Inspect **Network → request → Cookies**. Stay on the same hostname.

**Stuck?** A 400 on verification means check the email link. For 401 on refresh, log in again. For 403, check the CSRF header, allowed origin and permissions. For 429, wait for Retry-After.

## Renew an expired session

[![Renew an expired session](/docs/flows/refresh.svg)](/docs/flows/refresh.svg)

## Password recovery and provider sign-in

[![Password recovery and provider sign-in](/docs/flows/recovery.svg)](/docs/flows/recovery.svg)

## How roles and scopes control access

[![How roles and scopes control access](/docs/flows/permissions.svg)](/docs/flows/permissions.svg)`;

const email = 'sam@example.com';
const credentials = { email, password: 'LocalDemo-782!' };
const id = 'a58c093a-0111-4dc5-891b-d4b59a651c21';
const newPassword = 'LocalDemo-934!';
const grants = [{ permissionCode: 'users:read', effect: 'allow', scopeCode: 'own' }];
const examples: Record<string, unknown> = {
  RegisterDto: { ...credentials, displayName: 'Sam' },
  LoginDto: credentials,
  ForgotPasswordDto: { email },
  VerifyEmailDto: { token: 'PASTE_VERIFICATION_TOKEN' },
  ResetPasswordDto: { token: 'PASTE_RESET_TOKEN', newPassword },
  UpdateProfileDto: { displayName: 'Sam Lee' },
  ChangePasswordDto: { currentPassword: credentials.password, newPassword },
  UpdateUserStatusDto: { status: 'active' },
  CreateRoleDto: { name: 'profile_reader', grants },
  CreateScopeDto: { code: 'department', rank: 20 },
  SetRolePermissionsDto: { grants },
  SetUserRolesDto: { roleIds: [id] },
  CreateTeamDto: { name: 'Support' },
  SetTeamMembersDto: { userIds: [id] },
  EvaluatePolicyDto: { userId: id, permissionCode: 'users:read' },
};

const csrf = { csrfToken: 'EXAMPLE_ONLY_COPY_THE_LIVE_VALUE' };
const responses: Record<string, unknown> = {
  AuthController_register: { message: 'Verification email sent', userId: id },
  AuthController_resendVerification: { message: 'If the account is eligible, a verification email has been sent' },
  AuthController_verifyEmail: { verified: true },
  AuthController_login: {
    user: { id, email, displayName: 'Sam', roles: ['user'], emailVerified: true },
    ...csrf,
  },
  AuthController_getCsrfToken: csrf,
  AuthController_refresh: csrf,
  AuthController_forgotPassword: { message: 'If an account exists for that email, a password reset link has been sent' },
  AuthController_resetPassword: { reset: true },
};

const guides = {
  AuthController_register: ['Register a test account', 'Use a unique email and an 8–128 character password. Check your inbox next. If already registered, use resend-verification or login.'],
  AuthController_resendVerification: ['Resend verification', 'Enter the registered email. Only active, unverified accounts qualify. A generic 202 does not confirm delivery. Check Mailpit locally and use verify-email. Limit per 15 minutes is 3 per IP/email pair and 10 per IP.'],
  AuthController_verifyEmail: ['Verify email', 'Paste only the token from the verification email. Each link works once for 24 hours. If expired, use resend-verification. Then log in and check users/me.'],
  AuthController_login: ['Log in', 'Sets access, refresh and CSRF cookies. Save csrfToken for writes. Try GET /api/v1/users/me next. Login alone does not verify an email.'],
  AuthController_getCsrfToken: ['Get a fresh CSRF token', 'Replaces the csrf_token cookie. Copy the returned csrfToken to X-CSRF-Token on your next protected write. Previously copied values become stale.'],
  AuthController_refresh: ['Renew this session', 'Send the refresh cookie and current X-CSRF-Token with no body. Rotate once at a time. Reuse revokes the session. Save the new csrfToken before retrying your request.'],
  AuthController_logout: ['Sign out here', 'Ends this session and clears cookies. Expect an empty 204. GET /api/v1/users/me should now return 401.'],
  AuthController_logoutAll: ['Sign out everywhere', 'Revokes all your sessions, including this one. Sign in again to continue.'],
  AuthController_forgotPassword: ['Request a password reset', 'Enter the account email. The response is generic. Check your reset email, then use reset-password within one hour.'],
  AuthController_resetPassword: ['Reset a forgotten password', 'Use the token from the latest password reset email. This revokes all sessions. Log in with the new password.'],
  UsersController_getMe: ['Check your profile and permissions', 'After login, inspect emailVerified, roles and effectivePermissions. If unverified, use resend-verification.'],
  UsersController_updateMe: ['Edit your display name', 'Send the new name, then check GET /api/v1/users/me.'],
  UsersController_changePassword: ['Change your password', 'Include currentPassword if you have a password. Other sessions are revoked. This session stays active.'],
  UsersController_listUsers: ['Browse accessible users', 'Requires users:read. Scope limits the results. Use the returned cursor to request the next page.'],
  UsersController_updateUserStatus: ['Activate or suspend a user', 'Requires users:write. Choose an ID from the user list. Suspension revokes sessions.'],
  SessionsController_list: ['Find signed-in devices', 'Requires sessions:read. Look for isCurrent and copy a session ID to revoke a device.'],
  SessionsController_revoke: ['Revoke one session', 'Requires sessions:revoke. Use an ID from GET /api/v1/sessions. Revoking your current session signs you out.'],
  OidcController_listProviders: ['Find sign-in providers', 'Choose a configured provider before opening the sign-in URL in a browser.'],
  OidcController_startProviderFlow: ['Start provider sign-in', 'Open this URL in a browser tab. The redirect starts a transaction bound to this browser.'],
  OidcController_handleProviderCallback: ['Complete provider sign-in', 'The provider calls this URL with code and state. Start from the provider sign-in route to obtain a matching transaction cookie.'],
  OidcController_listAccounts: ['List your linked accounts', 'Review the provider names before unlinking an account.'],
  OidcController_unlinkAccount: ['Unlink a provider', 'Keep another sign-in method available. Removing the last one fails with 400.'],
  RbacController_listScopes: ['Inspect permission scopes', 'Use a scope code from this list when granting a permission.'],
  RbacController_createScope: ['Define a scope', 'Choose a unique code and rank. Custom scopes also need an evaluator.'],
  RbacController_listRoles: ['Inspect roles and grants', 'Copy role IDs for user assignments. Review existing grants before replacing them.'],
  RbacController_createRole: ['Create a role', 'Choose a unique role name and existing permission and scope codes. Then assign the role to a user.'],
  RbacController_setRolePermissions: ['Replace role grants', 'Send the complete set of grants to retain. An empty array removes all grants.'],
  RbacController_setUserRoles: ['Replace user roles', 'Use a user ID in the path and the full list of role IDs in the body. Omitted assignments are removed.'],
  RbacController_listTeams: ['Find teams', 'Use the team ID when managing members.'],
  RbacController_createTeam: ['Create a team', 'Choose a team name, then use the returned ID to set membership.'],
  RbacController_setTeamMembers: ['Replace team membership', 'Supply every user ID to retain. Omitted users lose membership.'],
  RbacController_evaluatePolicy: ['Check a permission', 'Test a user and permission code against an optional target user without modifying grants.'],
  AuditController_listAuditLogs: ['Review security events', 'Requires audit:read. Filter by actorId or action and use the returned cursor for the next page.'],
  HealthController_live: ['Check the process', 'A 200 confirms the API process is responding. Check readiness next.'],
  HealthController_ready: ['Check dependencies', 'Check PostgreSQL and Redis if this returns 503.'],
  JwksController_getJwks: ['Find public signing keys', 'Select the public key matching the JWT kid when validating access tokens downstream.'],
} as const;

const redirects = new Set(['OidcController_startProviderFlow', 'OidcController_handleProviderCallback']);
const publicRoutes = new Set([
  'AuthController_register', 'AuthController_resendVerification', 'AuthController_verifyEmail',
  'AuthController_getCsrfToken', 'AuthController_login', 'AuthController_forgotPassword',
  'AuthController_resetPassword', 'HealthController_live', 'HealthController_ready',
  'JwksController_getJwks', 'OidcController_listProviders', ...redirects,
]);

function describeAccess(operation: OperationObject, key: string, write: boolean): void {
  const refresh = key === 'AuthController_refresh';
  if (!publicRoutes.has(key)) {
    const cookie: SecurityRequirementObject = { cookie: [] };
    if (write) cookie['csrf-token'] = [];
    operation.security = refresh ? [{ refresh: [], 'csrf-token': [] }] : [cookie, { bearer: [] }];
    operation.responses[401] = { description: 'Session unavailable. Sign in again if refresh fails.' };
    operation.responses[403] = { description: 'Check permissions, origin and the latest CSRF token.' };
    if (write) {
      operation.description += '\n\n**Browser** — Set `X-CSRF-Token` to the latest `csrfToken` from login, refresh or GET /api/v1/auth/csrf-token.';
    }
  }
  if (key.startsWith('RbacController_')) operation.description += '\n\nRequires `roles:manage`.';
  if (!key.startsWith('HealthController_')) {
    operation.responses[429] = { description: 'Wait for Retry-After seconds before sending again.' };
  }
}

function addGuidance(doc: OpenAPIObject): void {
  for (const [name, schema] of Object.entries(doc.components?.schemas ?? {})) {
    if (name in examples && !('$ref' in schema)) schema.example = examples[name];
  }
  for (const path of Object.values(doc.paths)) {
    for (const method of ['get', 'post', 'patch', 'put', 'delete'] as const) {
      const operation = path[method];
      const key = operation?.operationId;
      if (!operation || !key || !Object.hasOwn(guides, key)) continue;
      const [summary, description] = guides[key as keyof typeof guides];
      operation.summary = summary;
      operation.description = description;
      if (redirects.has(key)) {
        operation.responses = { 302: { description: 'Follow the Location header in the same browser.' } };
      }
      for (const [status, response] of Object.entries(operation.responses)) {
        if (!response || !status.startsWith('2') || '$ref' in response) continue;
        response.description ||= status === '204' ? 'Success. Empty response body.' : description;
        if (key in responses) response.content = { 'application/json': { example: responses[key] } };
      }
      if (operation.requestBody) {
        operation.responses[400] = { description: 'Check required fields and any email token for expiry or prior use.' };
      }
      describeAccess(operation, key, method !== 'get');
    }
  }
}

// Scalar serializes this callback into the browser. Keep it self-contained.
function enableFlowLinks(): void {
  const upgrade = (): void => {
    const images = document.querySelectorAll<HTMLImageElement>('a > img[src^="/docs/flows/"]');
    images.forEach(async (image) => {
      if (image.dataset.loading) return;
      image.dataset.loading = 'true';
      const link = image.closest('a');
      if (!link) return;
      try {
        const response = await fetch(image.src);
        if (!response.ok) return;
        const svg = new DOMParser().parseFromString(await response.text(), 'image/svg+xml').documentElement;
        if (!(svg instanceof SVGSVGElement)) return;
        // Images disable SVG links. Inline only the locally served diagrams.
        svg.style.cssText = 'display:block;width:100%;max-width:640px;height:auto';
        svg.querySelector('style')?.remove();
        const name = image.src.split('/').pop()?.split('.')[0];
        svg.querySelector('title')?.setAttribute('id', name + '-title');
        svg.setAttribute('aria-labelledby', name + '-title');
        svg.querySelector('marker')?.setAttribute('id', name + '-arrow');
        svg.querySelector('[marker-end]')?.setAttribute('marker-end', 'url(#' + name + '-arrow)');
        svg.classList.add('api-flow');
        link.before(svg);
        link.textContent = 'Open full-size diagram';
      } catch {
        // Keep the original linked image if loading the interactive version fails.
      }
    });
  };
  upgrade();
  const observer = new MutationObserver(upgrade);
  observer.observe(document.body, { childList: true, subtree: true });
}

export function configureOpenApi(app: NestExpressApplication): void {
  const swaggerConfig = new DocumentBuilder()
    .setTitle('auth-service API')
    .setDescription(START_HERE)
    .addTag('auth', 'Start with register or login. Use resend-verification for an existing unverified account.')
    .setVersion('1.0.0')
    .addBearerAuth()
    .addCookieAuth(COOKIE_NAMES.ACCESS_TOKEN)
    .addApiKey({ type: 'apiKey', in: 'cookie', name: COOKIE_NAMES.REFRESH_TOKEN }, 'refresh')
    .addApiKey({ type: 'apiKey', in: 'header', name: HEADER_NAMES.CSRF_TOKEN }, 'csrf-token')
    .build();
  const openApiDoc = cleanupOpenApiDoc(SwaggerModule.createDocument(app, swaggerConfig));
  addGuidance(openApiDoc);
  SwaggerModule.setup('docs', app, openApiDoc, { ui: false });
  const server: Express = app.getHttpAdapter().getInstance();
  for (const name of ['session', 'refresh', 'recovery', 'permissions']) {
    server.get(`/docs/flows/${name}.svg`, (_req, res) => {
      res.sendFile(join(__dirname, 'flows', `${name}.svg`));
    });
  }
  server.get('/docs', (req, res, next) => {
    const nonce = randomBytes(16).toString('base64');
    const policy = helmet.contentSecurityPolicy({
      directives: {
        scriptSrc: ["'self'", 'https://cdn.jsdelivr.net', `'nonce-${nonce}'`],
        fontSrc: ["'self'", 'data:', 'https://fonts.scalar.com'],
      },
    });
    policy(req, res, (error) => {
      if (error) {
        next(error);
        return;
      }
      apiReference({
        onLoaded: enableFlowLinks,
        customCss: '.api-flow a { cursor:pointer } .api-flow a:is(:hover,:focus) rect { stroke:#214fa8;stroke-width:3 }',
        url: '/docs-json',
        cdn: 'https://cdn.jsdelivr.net/npm/@scalar/api-reference@1.89.0',
        nonce,
      })(req, res);
    });
  });
}
