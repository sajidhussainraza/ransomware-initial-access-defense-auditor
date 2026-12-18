# Checks

## MFA is phishable

Key `phishing_resistant_mfa`, severity critical, weight 20. Push fatigue and AiTM kits defeat basic MFA. Fix: Deploy phishing-resistant MFA for remote and admin access.

## Exposed services not inventoried

Key `exposed_services_inventoried`, severity critical, weight 18. Forgotten VPNs and RDP are ransomware entry points. Fix: Inventory and scan every internet-facing service weekly.

## Patch latency not measured

Key `patch_latency_measured`, severity high, weight 14. Edge CVEs are exploited within days of disclosure. Fix: Measure and cap patch latency for edge systems.

## Office macros not blocked

Key `macros_blocked`, severity high, weight 12. Macro malware still delivers loaders at scale. Fix: Block internet macros and enforce Mark-of-the-Web policy.

## Email authentication not enforced

Key `email_auth_enforced`, severity high, weight 12. Spoofed mail reaches staff without DMARC enforcement. Fix: Enforce SPF, DKIM and DMARC at reject.

## VPN not hardened

Key `vpn_hardened`, severity medium, weight 10. Single-factor VPN is a standing invitation. Fix: Require MFA, geo-policy and current firmware on VPN.

## No phishing report channel

Key `user_reporting_channel`, severity medium, weight 8. Staff who cannot report cannot warn you early. Fix: Provide one-click phishing reporting with feedback.

## Remote access not reviewed

Key `access_reviews_done`, severity low, weight 6. Stale vendor accounts outlive their contracts. Fix: Review remote and vendor access quarterly.
