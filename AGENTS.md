# Editing SIEM XR

SIEM XR helps analysts investigate SIEM alerts in a desktop browser or a WebXR headset. The gateway runs on the analyst's computer. It holds connector credentials and serves the client. The default profile uses read-only SIEM access.

## Working in this repository

- Read README.md for setup and docs/DEVELOPMENT.md for module ownership, test commands and packaging. Check the working tree before editing and preserve existing local changes.
- Keep SIEM queries in the gateway or connector layer. Use the shared alert schema for normalization. Preserve masking in the client, event stream and logs.
- Use synthetic fixtures and local fake services when developing. Isolate test settings, data and credentials in temporary directories. Never inspect a user's .env, credential store or incident data.
- Keep changes to live gateways, firewall rules, external services and publishing under the operator's control. Obtain explicit authorization before changing them.
- Use English for project documentation and code comments. Update the relevant user guide when behavior changes.
- Follow the release steps in docs/DEVELOPMENT.md when changing versions or building an installer. Report the checks performed and any desktop, headset or live integration behavior that still needs verification.
