# Branding

*Settings > Branding* sets the name and logo of your organization. They appear next to the product name in the menu and on the login page, and on PDF reports, also those sent by email. It needs `settings.write`.

- The logo is a PNG file of at most 256 KB and 1024 by 1024 pixels. SVG is refused, because it can contain scripts. A transparent picture that is readable on dark and light works best; reports are printed on white.
- The login page is public, so everyone who can open it sees the name and the logo.
- PDF reports use standard fonts, so characters outside ASCII in the name become `?` there.
- CSV exports, alert messages and the authenticator app keep the product name.

API: `GET /api/v1/branding` (public) and `PUT /api/v1/branding` with `{"organization": "Example Corp", "logo": "<base64 PNG>"}`. `null` removes a value.
