# Release notes

All three plugins share a version number, and every release carries all three.

## 1.3.0 (2026-12-15, preview)

- The admin reach report has a new section, Admins' PCs. It lists the joined Windows PCs used by accounts that can run the tenant, with each PC's users and last check-in, and who can send a script to those PCs through Intune without being able to run the tenant already. The section changes nobody's level.
- The report says whether each account that can run the tenant is cloud only or synced from on-premises. Synced ones are listed under Access to review, because Microsoft recommends cloud-only accounts for these roles.
- No new permissions are needed, and the other reports are unchanged.

## 1.2.1 (2026-12-15, preview)

- The admin reach report now lists Tenant Governance Administrator under Can run the tenant. Version 1.2.0 listed it under Other Tier 0. The role can let another tenant govern this one with any admin role, Global Administrator included. If you built the report with 1.2.0 for a tenant that uses this role, build it again.
- The report's tier list is up to date as of December 15, 2026, with 29 more application permissions.
- No new permissions are needed, and the other reports are unchanged.

## 1.2.0 (2026-12-15, preview)

- A new report, admin reach: every account, group and app with admin access to a tenant, in four levels by how far that access reaches. The levels are can run the tenant, one step away, other Tier 0 and Tier 1, and the report explains each one at the top. Ask for the admin reach report and its skill builds it.
- One diagram shows who can run the tenant and the role or permission that lets each one. A second shows what each account, group and app can reach, by part of the tenant: mail, files, devices, passwords and sign-in methods, and more. Select a name or a part to see the role or permission behind each line.
- An Access to review section lists disabled accounts that still hold top roles, and accounts and apps with high access that haven't signed in for 45 days.
- The report's tiers come from an open-source classification of Microsoft's enterprise access model. Its license notice is in the skill's `scripts` folder.
- No new permissions are needed.

## 1.1.0 (2026-12-15, preview)

- The SharePoint permissions report names the team behind each private and shared channel's site, says which kind of channel it is, and lists the site right after its team's own site.
- Accounts and groups that SharePoint still lists are marked the way the Inspect 365 app marks them: deleted, disabled or unverified. A group that was deleted no longer reads "members unknown".
- People from other organizations who are members of a shared channel are listed with the guests and marked "Another organization". Earlier versions said they couldn't sign in.
- In the copy for your own team, the links to a site, person or group open its SharePoint access in the Inspect 365 app.
- The mailboxes, Teams and SharePoint report shows what each site is connected to: a team, a Teams channel, a Microsoft 365 group, a group that no longer exists, or SharePoint only. Archived sites are counted on their own.
- The Copilot Cowork package no longer carries a copy of the connector's tool list. Copilot reads the tools from Inspect 365, so new ones arrive without a plugin update.
- The SharePoint permissions report shows more about each site. A summary under each site's name says whether its Microsoft 365 group is public or private, whether everyone in the organization can open it and at what level, when it was last active, who its owners are, which guests can open it, and who was granted access directly by name. Sites at a glance puts the same for every site in one table.
- Public group sites open to everyone in the organization are listed first, since every member of the organization can open them.
- New sections list the people granted access by name, and the guests who can open each site or library, with their account state and last sign-in.
- The report says who can create Microsoft 365 groups, and with them new Teams and group sites.
- Libraries and subsites that no longer inherit their permissions are called broken inheritance throughout, and the report explains what that means.
- The explorer opens with every kind of site shown, and SharePoint groups show under their own names.
- The version moves past 1.0, as Microsoft's Store checks require. No new permissions are needed.

## 0.8.6 (2026-11-25, preview)

- Each report is now a skill of its own: tenant overview, users and groups, devices, Entra apps, app access, installed software, and mailboxes with Teams and SharePoint. Ask for a report by name and the matching skill builds it. The reports themselves are unchanged.
- A new report, SharePoint permissions: who can open each SharePoint site and each document library, Teams sites included, with every group expanded to its people. It shows which libraries and subsites have unique permissions, what is open to everyone in the organization, and groups that hold a level with no one in them. It comes in two styles from the same data, a flat report to read or print and an explorer to look things up, and it asks which you want. It also asks whether the report is for your own team or for your client: the client's copy carries no Inspect 365 name or link.
- The SharePoint permissions report needs the tenant's SharePoint permissions in Inspect 365, which Inspect 365 collects once the tenant consents to **Sites.FullControl.All** under **SharePoint Online**. Until they are collected, the skill says so and stops.
- The plugin's self-test is a skill of its own. Asking "Test the Inspect 365 plugin." still runs it.
- Each skill now says where its scripts are, in the way each app expects.
- If you ask for a report or the self-test without naming a tenant, the plugin asks which tenant to use instead of picking one.
- The devices report no longer says every device reports Encrypted when a tenant has no active corporate devices.
- On a wide screen, a report's headline figures fit on one row.

## 0.6.3 (2026-11-05, preview)

The first public release, for Copilot Cowork, Claude and ChatGPT.

- The Inspect 365 connector and the reports skill with seven fact reports: tenant overview, users and groups, devices, Entra apps, app access, installed software, and mailboxes with Teams and SharePoint.
- The Entra apps report opens with a diagram of the data each app can reach.
- Asking "Test the Inspect 365 plugin." runs the plugin's self-test, which checks the installed files, the scripts and the connector.
