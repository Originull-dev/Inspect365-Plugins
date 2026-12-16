"""Admin reach recipe (folder admin_reach, id admin-reach), v0.5.0. Built from saved query results with no model.

    python3 skills/inspect365-report-recipes/recipes/admin_reach/build.py <run-dir>
    python3 skills/inspect365-report-recipes/render_report.py <run-dir> [--brand <profile.json>]
    python3 skills/inspect365-report-recipes/check_facts.py <run-dir>

Who can run the tenant, and who is one step away (2026-12-11). Four levels, and each account, group and app counts once, at
its highest:

  run    holds or can activate a role, or holds a Microsoft Graph permission, that can change who holds admin roles or sign in
         as someone who does (CONTROL_ROLES, CONTROL_PERMISSIONS)
  step   can act as an app at the first level (holds a role or permission that can change that app's credentials or owners, or
         owns it), or can add itself to a group at the first level (owns it, or manages PIM for groups)
  tier0  anything else in Tier 0 of tiers.json
  tier1  anything in Tier 1

Tier 0 alone is too wide to mean "can run the tenant": one action is enough, so it holds Global Reader (BitLocker keys) and
Billing Administrator. The first two levels are this recipe's own rules, each resting on Microsoft's text for the role or
permission; rules-basis.md in this folder gives the Microsoft Learn page and wording behind each one, and what was left out
because Learn doesn't support it. tiers.json and its license notice are in this folder; make_tiers.py rebuilds it.

0.2.0 (2026-12-11, after a cold review and a check of every rule on Microsoft Learn): which roles can act as an app comes from
each role's actions on Microsoft's page instead of a fixed list (adds Hybrid Identity Administrator, which can make itself an
owner; limits the Partner Tier1 Support role to apps registered in the tenant); a group whose members can activate a role is
listed; owners of groups are typed from the group record; an app published by Microsoft is listed when it can run the tenant;
a tenant with no sign-in dates no longer shows everything as unused; PrivilegedAccess.ReadWrite.AzureAD left the first level
(its API stopped on 2026-10-28) and the two PIM-for-app-role permissions joined it.

0.3.0 (2026-12-11): a diagram opens the first level, names on the left and the role or permission that lets each one run the
tenant on the right, the layout picked from three sketches. It is the template's diagram section with this recipe's own rows.

0.3.1 (2026-12-14): the four levels are explained in four cards under the title, each with its count, one sentence and an example
role, in place of the paragraph under the overview table. The box beside the title holds the first level's headline figures.

0.4.0 (2026-12-14): a second diagram, after Access to review, covers every level: names on the left under their level, and on
the right the parts of the tenant their roles and permissions reach, so a reader can pick mail or devices and see who reaches
it. A role's lines come from every Tier 0 and Tier 1 area Microsoft's actions for it fall in (tiers.json "areas"), grouped into
the parts listed in PARTS below. rules-basis.md gives the rule and what was checked; parts-list.md is the full list, written by
`python3 build.py --parts`.

0.4.1 (2026-12-15): the footer says the tiers come from an open-source classification without naming it, as the other reports
name no outside source. The license notice beside tiers.json still names it, which is what the license asks.

0.4.2 (2026-12-15): Tenant Governance Administrator moves to the first level. The role alone can invite another tenant to govern
this one and accept its request, and the request can carry any built-in admin role. tiers.json is rebuilt from both sources as
of that day: no role changed, and 29 application permissions are new.

0.5.0 (2026-12-15): a section after One step away lists the joined Windows PCs that accounts at the first level use, and who below
that level can send a script to them through Intune. It changes nobody's level. Accounts at the first level show whether they are
cloud only or synced from on-premises, and synced ones join Access to review. rules-basis.md gives Microsoft's text for both.

Application permissions come from each API's list of assigned apps and are matched on appRoleId, because the permission name in
an app's own list is wrong for seven Graph families. run.json "answers" may hold "emergencyAccounts", a list of user principal
names the provider confirms as emergency access accounts. Same inputs, same bytes.
"""
import json, pathlib, sys
from collections import defaultdict

HERE = pathlib.Path(__file__).resolve().parent  # tiers.json sits beside this file
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import Report, esc, n  # noqa: E402

TIERS = json.load(open(HERE / 'tiers.json', encoding='utf-8'))
QUIET_DAYS = 45
GRAPH, AAD_GRAPH = '00000003-0000-0000-c000-000000000000', '00000002-0000-0000-c000-000000000000'

# ---------------------------------------------------------------- the parts of the tenant, for the second diagram
# Each part, its name in the report, and the tier table's areas that land on it. The grouping is this recipe's own; rules-basis.md
# gives what each area holds and what was checked on Microsoft Learn, and parts-list.md lists every role and permission by part.
PARTS = [
    ('all', 'Everything in the tenant', ()),
    ('runapps', 'The apps that can run the tenant', ()),
    ('rungroups', 'The groups that can run the tenant', ()),
    ('roles', 'Admin roles and who holds them', ('Privileged IAM',)),
    ('passwords', 'Passwords and sign-in methods', ('Password Resets', 'Sign-in Methods', 'Privileged User Management', 'Password Reset')),
    ('users', 'User accounts', ('Global User Management', 'Lifecycle Workflows', 'Organizational Contacts')),
    ('groups', 'Groups and access packages', ('Group Management', 'Microsoft 365 Group Management', 'Entitlement Management')),
    ('licenses', 'Licenses and billing', ('License Management', 'Microsoft 365 Billing Management')),
    ('devices', 'Devices and their recovery keys', (
        'Global Endpoint Management', 'Global Endpoint Bitlocker Recovery', 'Global Endpoint Local Admin', 'Global Endpoint Local Administrator',
        'Global Endpoint Credential Management', 'Device Management', 'Cloud PC Administration', 'Cloud PKI', 'Certificate Management',
        'User Virtual Endpoint Management')),
    ('security', 'Security and sign-in settings', (
        'Conditional Access', 'Cross Tenant Partner Management', 'Authentication', 'Tenant Policy Management', 'Global Security and Compliance Management',
        'Identity Threat Detection and Response', 'Cloud Access Security Broker', 'Global Secure Access Management', 'Private Secure Access',
        'Endpoint Detection and Response', 'Public Key Infrastructure')),
    ('apps', 'Apps, service principals and agents', ('Application and Workload Identity', 'Application Provisioning', 'Agent Identity',
                                                     'Global Agent User Management')),
    ('directory', 'Directory and tenant settings', (
        'Tenant Management', 'Multi Tenant Management', 'Cross Tenant Management', 'Partner Delegated Administration', 'Tenant Governance',
        'Resource Policy', 'Privileged ABAC', 'ABAC', 'ABAC (Reader)', 'External Identities', 'Hybrid Identity Synchronization',
        'Directory Synchronization', 'User Lifecycle and Provisioning Management', 'Backup and Recovery', 'Tenant Configuration (Reader)')),
    ('mail', 'Mail and calendars', ('Microsoft Exchange Online', 'Exchange Online', 'Exchange Administration', 'Mail and Messaging')),
    ('files', 'Files and sites', ('Microsoft SharePoint', 'SharePoint Administration', 'SharePoint Operations', 'Microsoft OneNote')),
    ('teams', 'Teams', ('Teams', 'Microsoft Teams', 'Teams Administration')),
    ('logs', 'Logs, reports and compliance', ('Security and Compliance', 'Microsoft Purview', 'Microsoft Information Protection', 'Data Governance',
                                              'Rights Management', 'Health Monitoring', 'Log Analytics')),
    ('other', 'Other Microsoft 365 services', (
        'AI Interaction', 'Approval Workflows', 'Azure DevOps', 'Backup and Restore', 'Business Apps Management', 'Business Scenarios',
        'Cloud Infrastructure Entitlement Management', 'Copilot', 'Customer Booking', 'DevOps Operations', 'Dynamics 365', 'Education',
        'External Connectors', 'Governance Insights', 'Graph Connectors', 'Industry Data', 'Learning', 'Microsoft 365 Backup', 'Microsoft 365 Platform Management',
        'Microsoft 365 Platform Operations', 'Microsoft 365 Support Operations', 'Microsoft Copilot', 'Microsoft Dragon', 'Microsoft Edge', 'Microsoft Forms',
        'Microsoft People', 'Microsoft Places', 'Microsoft Search', 'Microsoft Viva', 'People', 'Power BI Administration', 'Printer Management',
        'Support and Service Health', 'Tasks and Planner', 'User Hardware Management', 'Verified Credentials', 'Verified ID', 'Virtual Visits',
        'Viva Engage', 'Yammer')),
]
PART, PART_OF = {k: label for k, label, _ in PARTS}, {a: k for k, _, areas in PARTS for a in areas}
# Rights nearly every admin role has: to open support requests and read service health and the message center.
INCIDENTAL, READS_SETTINGS = {'Microsoft 365 Support Operations', 'Support and Service Health'}, 'Tenant Configuration (Reader)'
# Permissions whose area in the tier table is wider than what they reach: area -> (start of the permission's name, part).
PERMISSION_MOVED = {
    'Authentication': (('UserAuthMethod', 'passwords'), ('UserAuthenticationMethod', 'passwords'), ('UserCertificateIds', 'users')),
    'Global User Management': (('User-PasswordProfile', 'passwords'),),
    'Microsoft 365 Platform Management': (
        ('BitlockerKey', 'devices'), ('CloudPC', 'devices'), ('DeviceLocalCredential', 'devices'), ('DeviceManagement', 'devices'),
        ('DeviceTemplate', 'devices'), ('WindowsUpdates', 'devices'), ('MultiTenantOrganization', 'directory'), ('OrgContact', 'users'),
        ('PartnerBilling', 'licenses'), ('User-LifeCycleInfo', 'users')),
    'Security and Compliance': (
        ('IdentityProvider', 'directory'), ('OrganizationalBranding', 'directory'), ('IdentityNotifications', 'directory'), ('Contracts', 'directory'),
        ('PrivilegedAssignmentSchedule', 'directory'), ('MutualTlsOauthConfiguration', 'apps'), ('SpiffeTrustDomain', 'apps'), ('MailboxItem', 'mail')),
    'Endpoint Detection and Response': (('Machine.', 'devices'),),
    'Backup and Restore': (('HardDeletionSetting', 'directory'), ('EntraBackup', 'directory')),
}
NO_PART = set()  # areas the list above doesn't have yet: drawn as other services, and named at the end of parts-list.md


def part_of(area):
    if area not in PART_OF:
        NO_PART.add(area)
    return PART_OF.get(area, 'other')


def role_parts(role):
    """The parts of the tenant a role reaches: {part: {'read': whether the role can only read there, 'areas': the areas behind it}}.

    A role's areas come in four kinds, and only the first kind it has draws lines: areas where it can change something or that are
    Tier 0 (which is how a reader of BitLocker keys gets its line); areas it can only read; settings it can only read; and the
    rights nearly every admin role has. So Global Reader has one line, to devices, and Directory Readers one, to the directory."""
    def kind(tier, area, changes):
        return 3 if area in INCIDENTAL else 0 if tier == 0 or changes else 2 if area == READS_SETTINGS else 1

    areas = role.get('areas') or []
    first = min((kind(*a) for a in areas), default=None)
    out = {}
    for tier, area, changes in areas:
        if kind(tier, area, changes) == first:
            line = out.setdefault(part_of(area), {'read': True, 'areas': []})
            line['read'] = line['read'] and not changes
            line['areas'] += [area] if area not in line['areas'] else []
    return out


def permission_part(name, area):
    """The part of the tenant an application permission reaches, from its area in the tier table."""
    return next((part for start, part in PERMISSION_MOVED.get(area, ()) if name.startswith(start)), None) or part_of(area)


if sys.argv[1:] == ['--parts']:  # the full list, for parts-list.md: python3 build.py --parts > parts-list.md
    by_api = {GRAPH: 'Microsoft Graph', '00000002-0000-0ff1-ce00-000000000000': 'Office 365 Exchange Online',
              '00000003-0000-0ff1-ce00-000000000000': 'Office 365 SharePoint Online'}
    print('# Admin reach report: every role and permission, by the part of the tenant it reaches\n')
    print(f'Written by `python3 build.py --parts` from `tiers.json` (sources read on {TIERS["source"]["read"]}) and the part list in `build.py`. '
          'Don’t edit it by hand; rerun the command after either changes. `rules-basis.md` says how the list is made and what was checked.\n')
    print('## Roles\n\n| Role | Tier | Reaches |\n|---|---|---|')
    for role in sorted(TIERS['roles'].values(), key=lambda r: (r['tier'], r['name'])):
        if role['tier'] <= 1:
            found = role_parts(role)
            print(f'| {role["name"]} | {role["tier"]} | '
                  + '; '.join(PART[k] + (' (read only)' if found[k]['read'] else '') for k, _, _ in PARTS if k in found) + ' |')
    print('\n## Application permissions\n')
    for key, label, _ in PARTS:
        apis = defaultdict(list)
        for api, perms in TIERS['permissions'].items():
            for name, (tier, area) in perms.items():
                if tier <= 1 and api != AAD_GRAPH and permission_part(name, area) == key:
                    apis[api].append(f'{name} ({tier})')
        if apis:
            print(f'### {label}\n')
            for api in sorted(apis, key=lambda a: (a != GRAPH, a)):
                print(f'{by_api.get(api, "API " + api)}: ' + ', '.join(sorted(apis[api], key=str.casefold)) + '\n')
    if NO_PART:
        print('## Areas with no part yet, listed above as other services\n\n' + ', '.join(sorted(NO_PART)))
    sys.exit(0)

R = Report(__file__, 'admin-reach', '0.5.0', 'Admin reach report')
D, fact, when, day = R.D, R.fact, R.when, R.day
# Microsoft tenants that publish apps, the same list as the app access recipe.
MICROSOFT_TENANTS = ['f8cdef31-a31e-4b4a-93e4-5f571e91255a', '72f988bf-86f1-41af-91ab-2d7cd011db47',
                     'cdc5aeea-15c5-4db6-b079-fcadd2505dc2', '33e01921-4d64-4f8c-a055-5bdaffd5e33d',
                     '0d933fb8-3f65-4722-9430-08d60fc88af4', '975f013f-7f24-47e8-a7d3-abc4752bf346',
                     '47df5bb7-e6bc-4256-afb0-dd8c8e3c1ce8']

# ---------------------------------------------------------------- what each role and permission allows, from Microsoft's text
CONTROL_ROLES = {
    '62e90394-69f5-4237-9190-012177145e10': 'every setting in the tenant, admin roles included',                        # Global Administrator
    'e8611ab8-c189-46e8-94e1-60213ab1f814': 'can assign any admin role, Global Administrator included',                  # Privileged Role Administrator
    '7be44c8a-adaf-4e2a-84d6-ab2649e08a13': 'can reset the password and sign-in methods of any account, Global Administrators included',  # Privileged Authentication Administrator
    'e00e864a-17c5-4a4b-9c06-f5b95a8d5bd8': 'can reset any password, Global Administrators included',                    # Partner Tier2 Support
    '1981f584-96e9-4a6f-95b0-f522373f8fae': 'can let another tenant govern this one, with any admin role, Global Administrator included',  # Tenant Governance Administrator
}
ROLES_VIA_PIM = 'can assign admin roles through Privileged Identity Management'
PERMISSIONS_VIA_PIM = 'can grant itself or another app any permission through Privileged Identity Management'
# PrivilegedAccess.ReadWrite.AzureAD is not here: the only API that took it stopped returning data on 2026-10-28 (Microsoft Learn).
CONTROL_PERMISSIONS = {
    'RoleManagement.ReadWrite.Directory': 'can give itself or anyone else any admin role',
    'AppRoleAssignment.ReadWrite.All': 'can grant itself or another app any permission',
    'PrivilegedAssignmentSchedule.ReadWrite.EntraAppRole': PERMISSIONS_VIA_PIM, 'PrivilegedEligibilitySchedule.ReadWrite.EntraAppRole': PERMISSIONS_VIA_PIM,
    'RoleAssignmentSchedule.ReadWrite.Directory': ROLES_VIA_PIM, 'RoleEligibilitySchedule.ReadWrite.Directory': ROLES_VIA_PIM,
    'UserAuthenticationMethod.ReadWrite.All': 'can add or change the sign-in methods of any account',
    'UserAuthMethod-TAP.ReadWrite.All': 'can issue a Temporary Access Pass, a passcode that signs in as the account, to any account the tenant’s policy allows one for',
}
# What a role's actions let it do to apps, as make_tiers.py reads them from Microsoft's role pages (tiers.json "can").
CAN = {'appCredentials': ('applications', ('credentials/update', 'allproperties/alltasks', 'allproperties/update')),
       'appOwners': ('applications', ('owners/update', 'allproperties/alltasks', 'allproperties/update')),
       'spCredentials': ('serviceprincipals', ('credentials/update', 'allproperties/alltasks', 'allproperties/update')),
       'spOwners': ('serviceprincipals', ('owners/update', 'allproperties/alltasks', 'allproperties/update'))}
APP_ADMIN_PERMISSION, OWNED_APPS_PERMISSION = 'Application.ReadWrite.All', 'Application.ReadWrite.OwnedBy'
# Who can send a script to a Windows PC through Intune. Microsoft's role pages give Intune's allTasks action to this role and Global
# Administrator alone. The second permission is listed as enough on one of Microsoft's two pages for the call and not on the other.
INTUNE_ADMINISTRATOR = '3a2c62db-5318-420d-8d74-23affee5d9d5'
SCRIPT_PERMISSION, SCRIPT_PERMISSION_UNSURE = 'DeviceManagementScripts.ReadWrite.All', 'DeviceManagementConfiguration.ReadWrite.All'
# Where an account is managed, as the collector writes it, in the report's words.
MANAGED = {'Microsoft Entra ID': 'Cloud only', 'Microsoft Entra ID · previously synced': 'Cloud only, synced before',
           'On-premises AD': 'Synced from on-premises', 'External Identity': 'Guest'}
GROUP_PERMISSIONS = {'PrivilegedAccess.ReadWrite.AzureADGroup', 'PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup',
                     'PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup'}
# Plain labels for what puts a role or permission in Tier 0; anything else prints the tier list's own service name.
REASON = {
    'Application and Workload Identity': 'Apps and service principals', 'Global User Management': 'User accounts',
    'Global Agent User Management': 'Agent accounts', 'Agent Identity': 'Agent identities', 'Group Management': 'Groups',
    'Global Endpoint Management': 'Devices', 'Global Endpoint Bitlocker Recovery': 'BitLocker recovery keys',
    'Global Endpoint Local Admin': 'Local administrator passwords', 'Global Endpoint Local Administrator': 'Local administrator on devices',
    'Authentication': 'Sign-in settings', 'Tenant Management': 'Tenant settings', 'Tenant Policy Management': 'Tenant policies',
    'Privileged IAM': 'Admin roles', 'Privileged User Management': 'Admin accounts', 'Entitlement Management': 'Access packages and reviews',
    'User Lifecycle and Provisioning Management': 'User provisioning', 'License Management': 'Licenses',
    'Cloud Access Security Broker': 'Defender for Cloud Apps', 'Identity Threat Detection and Response': 'Identity protection',
    'Global Security and Compliance Management': 'Security and compliance settings', 'Private Secure Access': 'Private network connectors',
    'Privileged ABAC': 'Custom security attributes', 'Multi Tenant Management': 'Multitenant organization settings',
    # areas the second diagram also prints: Tier 1 areas, and the ones make_tiers.py names itself
    'Password Resets': 'Password resets', 'Sign-in Methods': 'Sign-in methods', 'Lifecycle Workflows': 'Lifecycle workflows',
    'Organizational Contacts': 'Organizational contacts', 'Application Provisioning': 'App provisioning',
    'Microsoft 365 Group Management': 'Microsoft 365 groups', 'Microsoft 365 Billing Management': 'Billing and subscriptions',
    'Microsoft Exchange Online': 'Exchange Online', 'Microsoft SharePoint': 'SharePoint', 'Security and Compliance': 'Logs, reports and compliance',
    'Microsoft Information Protection': 'Information protection', 'Cross Tenant Partner Management': 'Cross-tenant access settings for partners',
    'Cross Tenant Management': 'Partner admin relationships', 'Tenant Configuration (Reader)': 'Tenant settings',
    'ABAC (Reader)': 'Custom security attributes', 'Hybrid Identity Synchronization': 'Directory synchronization',
    'External Identities': 'External identity settings',
    'Backup and Recovery': 'Directory backups', 'Resource Policy': 'Resource policies', 'Tenant Governance': 'Tenant governance',
    'User Virtual Endpoint Management': 'Cloud PCs', 'User Hardware Management': 'Hardware warranty claims',
    'Global Secure Access Management': 'Global Secure Access', 'Business Apps Management': 'Power Platform and Fabric',
    'Cloud Infrastructure Entitlement Management': 'Permissions Management', 'Microsoft 365 Platform Operations': 'Microsoft 365 service settings',
    'Microsoft 365 Support Operations': 'Service health, support requests and usage reports',
    'Support and Service Health': 'Azure service health and support requests', 'Yammer': 'Viva Engage',
    'Microsoft 365 Backup': 'Microsoft 365 Backup', 'Microsoft People': 'People settings and profile photos'}
LEVELS = ['run', 'step', 'tier0', 'tier1']
LEVEL = {'run': 'Can run the tenant', 'step': 'One step away', 'tier0': 'Other Tier 0', 'tier1': 'Tier 1'}


def cols(rec, prefix, keys):
    arrays = [rec.get(f'{prefix}[].{k}') or [] for k in keys]
    if len({len(a) for a in arrays}) > 1:
        sys.exit(f'{prefix}[] arrays of {rec.get("displayName")!r} differ in length, so they cannot be paired')
    return [dict(zip(keys, row)) for row in zip(*arrays)]


# ---------------------------------------------------------------- custom roles join the tier list, tiered by their actions
CUSTOM = []
for item in R.rows('custom_roles'):
    p = item['payload']
    found = [TIERS['actions'].get(a.lower()) or TIERS['actions'].get(a.lower().replace('.myorganization', ''))
             for block in p.get('rolePermissions') or [] if (block.get('condition') or '').strip() != '$SubjectIsOwner'
             for a in block.get('allowedResourceActions') or []]
    tier = min((f[0] for f in found if f), default=None)
    acts = {a.lower().replace('.myorganization', '') for b in p.get('rolePermissions') or [] if (b.get('condition') or '').strip() != '$SubjectIsOwner'
            for a in b.get('allowedResourceActions') or []}
    areas = defaultdict(int)  # (tier, area) -> 1 when an action there does more than read, as make_tiers.py records for built-in roles
    for a in sorted(acts):
        f = TIERS['actions'].get(a)
        if f and f[0] <= 1:
            areas[(f[0], f[1])] |= not a.endswith('/read')
    role = {'name': p['displayName'], 'tier': tier, 'for': sorted({f[1] for f in found if f and f[0] == tier}), 'custom': True,
            'areas': sorted([t, area, int(v)] for (t, area), v in areas.items()),
            'can': sorted(k for k, (obj, ends) in CAN.items() if any(f'microsoft.directory/{obj}/{e}' in acts for e in ends))}
    TIERS['roles'][p['templateId']] = role
    CUSTOM.append(role)


def role_tier(rid):
    return (TIERS['roles'].get(rid) or {}).get('tier')


def role_can(rid):
    return set((TIERS['roles'].get(rid) or {}).get('can') or [])


# ---------------------------------------------------------------- who holds what
USERS, GROUPS, APPS = {}, {g['id']: g for g in R.rows('role_groups')}, {}
for q in ('role_users', 'eligible_users', 'eligible_group_users', 'group_role_users', 'owner_users'):
    for u in R.rows(q):
        USERS.setdefault(u['id'], u)
for q in ('client_apps', 'role_apps'):
    for a in R.rows(q):
        APPS.setdefault(a['id'], a)
ROLES = defaultdict(list)  # principal id -> {'role', 'name', 'active', 'via', 'scope'}


def grant(pid, rid, name, active, via=None, scope='/'):
    row = {'role': rid, 'name': name, 'active': active, 'via': via, 'scope': scope}
    if row not in ROLES[pid]:
        ROLES[pid].append(row)


GROUP_ROLES = {i: cols(g, 'directoryRoles', ['roleTemplateId', 'displayName']) for i, g in GROUPS.items()}
for q in ('role_users', 'role_apps'):
    for p in R.rows(q):
        for r in cols(p, 'directoryRoles', ['roleTemplateId', 'displayName']):
            grant(p['id'], r['roleTemplateId'], r['displayName'], True)
MEMBER_KIND, MEMBER_NAME = {}, {}  # members of role groups: an app in such a group gets its roles as a person does
OWNER_KIND = {}                     # owners of role groups and of apps, who may hold no role of their own
for g in GROUPS.values():
    for m in cols(g, 'members', ['id', 'displayName', 'entityType']):
        if m['entityType'] in ('core_user', 'core_servicePrincipal'):
            MEMBER_KIND[m['id']] = 'user' if m['entityType'] == 'core_user' else 'app'
            MEMBER_NAME[m['id']] = m['displayName']
    for o in cols(g, 'owners', ['id', 'displayName', '@odata.type']):
        OWNER_KIND[o['id']] = 'user' if o['@odata.type'] == '#microsoft.graph.user' else 'app'
        MEMBER_NAME.setdefault(o['id'], o['displayName'])
for i, roles in GROUP_ROLES.items():
    for r in roles:
        grant(i, r['roleTemplateId'], r['displayName'], True)
        for m in GROUPS[i].get('members[].id') or []:
            if m in MEMBER_KIND:
                grant(m, r['roleTemplateId'], r['displayName'], True, GROUPS[i]['displayName'])
GROUP_CAN = defaultdict(dict)  # group id -> {(role id, scope): name}: roles the group's members can activate, read from those members
for u in R.rows('eligible_users'):
    for e in u['eligiblePimRoles']:
        scope = e.get('directoryScopeId') or '/'
        grant(u['id'], e['roleTemplateId'], e['roleDisplayName'], False, e.get('viaGroupDisplayName'), scope)
        if e.get('viaGroupId'):
            GROUP_CAN[e['viaGroupId']][(e['roleTemplateId'], scope)] = e['roleDisplayName']
            GROUPS.setdefault(e['viaGroupId'], {'id': e['viaGroupId'], 'displayName': e.get('viaGroupDisplayName') or e['viaGroupId']})
for gid, roles in GROUP_CAN.items():
    for (rid, scope), name in roles.items():
        grant(gid, rid, name, False, None, scope)
ELIGIBLE_OWNER = defaultdict(set)  # group id -> users who can activate its ownership
for u in R.rows('eligible_group_users'):
    for e in u['eligiblePimGroups']:
        if e['accessId'] == 'owner':
            ELIGIBLE_OWNER[e['groupId']].add(u['id'])
        else:
            for r in GROUP_ROLES.get(e['groupId'], []):
                grant(u['id'], r['roleTemplateId'], r['displayName'], False, e['groupDisplayName'])
            for (rid, scope), name in GROUP_CAN.get(e['groupId'], {}).items():
                grant(u['id'], rid, name, False, e['groupDisplayName'], scope)

PERMS, NAME, RETIRED = defaultdict(set), {}, defaultdict(int)  # app id -> {(API, permission, label, tier, service)}
untiered = set()
for api in R.rows('api_assignments'):
    roles = {r['id']: r for r in cols(api, 'appRoles', ['id', 'value', 'displayName'])}
    for a in cols(api, 'appRoleAssignedTo', ['principalId', 'principalDisplayName', 'principalType', 'appRoleId']):
        role = roles.get(a['appRoleId'])
        if a['principalType'] != 'ServicePrincipal' or not role or not role.get('value'):
            continue
        NAME[a['principalId']] = a['principalDisplayName']
        if api['appId'] == AAD_GRAPH:
            RETIRED[a['principalId']] += 1
            continue
        tier, service = TIERS['permissions'].get(api['appId'], {}).get(role['value']) or (None, None)
        if tier is None:
            untiered.add((api['displayName'], role['value']))
        PERMS[a['principalId']].add((api['displayName'], role['value'], role.get('displayName') or role['value'], tier, service, api['appId']))
NAME.update(MEMBER_NAME)
NAME.update({i: a['displayName'] for i, a in APPS.items()})


def graph_perms(i):
    return {v for _, v, _, _, _, api in PERMS[i] if api == GRAPH}


def microsoft(i):
    return (APPS.get(i) or {}).get('appOwnerOrganizationId') in MICROSOFT_TENANTS


def wide(r):
    return r['scope'] == '/'


# ---------------------------------------------------------------- level 1: can run the tenant
KIND = {}
for i in set(ROLES) | set(PERMS):
    KIND[i] = 'user' if i in USERS else 'group' if i in GROUPS else 'app' if i in APPS or i in PERMS else MEMBER_KIND.get(i, 'user')
run_roles, run_perms = defaultdict(list), defaultdict(list)
for i in KIND:
    run_roles[i] = [r for r in ROLES[i] if r['role'] in CONTROL_ROLES and wide(r)]
    run_perms[i] = sorted(graph_perms(i) & set(CONTROL_PERMISSIONS)) if KIND[i] == 'app' else []
RUN = {i for i in KIND if run_roles[i] or run_perms[i]}
# An app published by Microsoft is left out below the first level, as in the app access report, and never hidden at it.
LISTED = {i for i in KIND if not (KIND[i] == 'app' and microsoft(i))} | RUN
RUN_APPS = {i for i in RUN if KIND[i] == 'app'}
RUN_GROUPS = {i for i in RUN if KIND[i] == 'group'}
# Apps a password can be added to: not a managed identity, and not Microsoft's own.
TARGETS = {i for i in RUN_APPS if not microsoft(i) and (APPS.get(i) or {}).get('servicePrincipalCategory') != 'Managed Identity'}
HOME_TARGETS = {i for i in TARGETS if (APPS.get(i) or {}).get('appOwnerOrganizationId') == R.run['tenantId'] and (APPS.get(i) or {}).get('appRegistration.id')}

# ---------------------------------------------------------------- level 2: one step away
REGISTRATION = {a['appRegistration.id']: i for i, a in APPS.items() if a.get('appRegistration.id')}
OWNS = defaultdict(set)  # owner id -> apps at the first level it owns
for e in R.rows('app_owners'):
    target = REGISTRATION.get(e['destinationId']) if e['destinationType'] == 'core_application' else e['destinationId']
    if target in TARGETS and e['sourceId'] != target:
        OWNS[e['sourceId']].add(target)
        OWNER_KIND.setdefault(e['sourceId'], 'user' if e.get('sourceType') == 'core_user' else 'app')
for i in TARGETS:
    for o in (APPS.get(i) or {}).get('owners') or []:
        NAME.setdefault(o['id'], o.get('displayName') or o['id'])
        if o.get('@odata.type'):
            OWNER_KIND.setdefault(o['id'], 'user' if o['@odata.type'] == '#microsoft.graph.user' else 'app')
        if o['id'] != i:
            OWNS[o['id']].add(i)
OWNS_GROUP = defaultdict(set)
for g in RUN_GROUPS:
    for o, nm in zip(GROUPS[g].get('owners[].id') or [], GROUPS[g].get('owners[].displayName') or []):
        NAME.setdefault(o, nm)
        OWNS_GROUP[o].add((GROUPS[g]['displayName'], True))
    for o in ELIGIBLE_OWNER[g]:
        OWNS_GROUP[o].add((GROUPS[g]['displayName'], False))
for i in list(OWNS) + list(OWNS_GROUP):
    if i not in KIND:
        # An owner who holds no role: a person unless the owner record says it is an app.
        KIND[i] = 'user' if i in USERS else OWNER_KIND.get(i, 'user')
        if not (KIND[i] == 'app' and microsoft(i)):
            LISTED.add(i)
run_apps_n = fact('run.apps', len(RUN_APPS), 'role_apps + api_assignments')
targets_n = fact('step.targets', len(TARGETS), 'run.apps, less managed identities and apps published by Microsoft')
home_n = fact('step.targetsRegisteredHere', len(HOME_TARGETS), 'step.targets')
ANY_APP = f'any of the {n(targets_n)} apps that can run the tenant' if targets_n != 1 else 'the app that can run the tenant'
ANY_HOME_APP = (f'any of the {n(home_n)} apps that can run the tenant and are registered in it' if home_n != 1
                else 'the app that can run the tenant and is registered in it')


def app_reach(can):
    """What a role with these rights over apps can do to the apps at the first level, or None."""
    if 'spCredentials' in can:
        return f'can add a password to {ANY_APP} and act as it'
    if 'spOwners' in can:
        return f'can make itself an owner of {ANY_APP}, then add a password to it and act as it'
    if HOME_TARGETS and 'appCredentials' in can:
        return f'can add a password to {ANY_HOME_APP} and act as it'
    if HOME_TARGETS and 'appOwners' in can:
        return f'can make itself an owner of {ANY_HOME_APP}, then add a password to it and act as it'
    return None


def names(items):
    items = [D(x) for x in items]
    return items[0] if len(items) == 1 else ', '.join(items[:-1]) + ' and ' + items[-1]


def steps(i):
    """Each way this account, group or app is one step from the first level: held now, a sentence, a short name, and whether the
    way in is an app or a group at the first level."""
    out = []
    if TARGETS:
        seen = {}
        for r in ROLES[i]:
            reach = app_reach(role_can(r['role'])) if wide(r) and r['role'] not in CONTROL_ROLES else None
            if reach:
                key = (r['name'], r['via'], reach)
                seen[key] = seen.get(key, False) or r['active']
        for (role, via, reach), active in sorted(seen.items(), key=lambda x: (not x[1], x[0][0], x[0][1] or '')):
            hold = (('Holds ' if active else 'Can activate ') if KIND[i] != 'group' else ('Holds ' if active else 'Its members can activate ')) + D(role)
            out.append((active, f'{hold}{f" through the group {D(via)}" if via else ""}, which {reach}.', role, 'apps'))
        if KIND[i] == 'app' and APP_ADMIN_PERMISSION in graph_perms(i):
            out.append((True, f'Holds {D(APP_ADMIN_PERMISSION)}, which can add a password to {ANY_APP} and act as it.', APP_ADMIN_PERMISSION, 'apps'))
        # A person who owns an app can add a password to it. An app that owns one needs Application.ReadWrite.OwnedBy as well
        # (with Application.ReadWrite.All it is covered by the sentence above).
        owned = names(sorted({NAME[a] for a in OWNS[i]}, key=str.casefold)) if OWNS[i] else None
        if owned and KIND[i] == 'user':
            out.append((True, f'Owns {owned}, so can add a password to it and act as it.', f'Owner of {owned}', 'apps'))
        elif owned and OWNED_APPS_PERMISSION in graph_perms(i) and APP_ADMIN_PERMISSION not in graph_perms(i):
            out.append((True, f'Owns {owned} and holds {D(OWNED_APPS_PERMISSION)}, so can add a password to it and act as it.', f'Owner of {owned}', 'apps'))
    # Only a person: an app that owns a role group needs RoleManagement.ReadWrite.Directory to change its members, which is the
    # first level already.
    for group, active in sorted(OWNS_GROUP[i]) if KIND[i] == 'user' else []:
        out.append((active, f'{"Owns" if active else "Can activate ownership of"} the group {D(group)}, so can add members to it.', f'Owner of {D(group)}', 'groups'))
    if RUN_GROUPS and KIND[i] == 'app':
        for p in sorted(graph_perms(i) & GROUP_PERMISSIONS):
            out.append((True, f'Holds {D(p)}, which can add members to {names(sorted(GROUPS[g]["displayName"] for g in RUN_GROUPS))}.', p, 'groups'))
    return out


STEPS = {i: steps(i) for i in LISTED}
STEP = {i for i in LISTED - RUN if STEPS[i]}


# ---------------------------------------------------------------- levels 3 and 4
def at_tier(i, tier):
    return ([r for r in ROLES[i] if role_tier(r['role']) == tier], sorted(p for p in PERMS[i] if p[3] == tier))


TIER0 = {i for i in LISTED - RUN - STEP if any(at_tier(i, 0))}
TIER1 = {i for i in LISTED - RUN - STEP - TIER0 if any(at_tier(i, 1))}
SETS = {'run': RUN, 'step': STEP, 'tier0': TIER0, 'tier1': TIER1}


def held_now(i, level):
    """Whether an account's place at its level needs no PIM activation."""
    if level == 'run':
        return any(r['active'] for r in run_roles[i])
    if level == 'step':
        return any(active for active, *_ in STEPS[i])
    return any(r['active'] for r in at_tier(i, 0 if level == 'tier0' else 1)[0])


ROWS = [('Accounts, active now', 'user', True), ('Accounts, can activate', 'user', False), ('Groups', 'group', None), ('Apps', 'app', None)]
MATRIX = {label: {lv: sorted(i for i in SETS[lv] if KIND[i] == kind and (active is None or held_now(i, lv) == active)) for lv in LEVELS}
          for label, kind, active in ROWS}
COUNT = {label: {LEVEL[lv]: len(ids) for lv, ids in row.items()} for label, row in MATRIX.items()}
fact('levels', COUNT, 'every role, eligibility, permission and owner query')
fact('levels.byKind', {LEVEL[lv]: {k: sum(1 for i in SETS[lv] if KIND[i] == k) for k in ('user', 'group', 'app')} for lv in LEVELS}, 'levels')
TOTAL = fact('levels.total', {LEVEL[lv]: len(SETS[lv]) for lv in LEVELS}, 'levels')


# ---------------------------------------------------------------- cells
def user_seen(i):
    u = USERS.get(i) or {}
    return when(u.get('lastSuccessfulSignInDateTime') or u.get('lastSignInDateTime'))


def app_seen(i):
    return when((APPS.get(i) or {}).get('lastSignInDateTime'))


def seen(i):
    return user_seen(i) if KIND[i] == 'user' else app_seen(i) if KIND[i] == 'app' else None


# Sign-in dates need Microsoft Entra ID P1. Where the data holds none for accounts, or none for apps, nothing is called unused.
SIGN_INS = {'user': any(user_seen(i) for i in USERS), 'app': any(app_seen(i) for i in APPS)}


def seen_cell(i):
    if KIND[i] == 'group':
        return '—'
    if i not in (USERS if KIND[i] == 'user' else APPS):
        return 'Not in the collected data'
    if not SIGN_INS[KIND[i]]:
        return 'Not collected'
    return day(seen(i), none='Never signed in' if KIND[i] == 'user' else 'No sign-in recorded')


def enabled(i):
    return (USERS.get(i) or APPS.get(i) or {}).get('accountEnabled') is not False


def quiet(i):
    if not SIGN_INS.get(KIND[i]):
        return False
    d = seen(i)
    return d is None or R.age(d) > QUIET_DAYS


def managed(i):
    name = (USERS.get(i) or {}).get('directorySource.name')
    return MANAGED.get(name) or (D(name) if name else 'Not in the collected data')


def synced(i):
    return (USERS.get(i) or {}).get('directorySource.name') == 'On-premises AD'


def label_of(i):
    return (USERS.get(i) or GROUPS.get(i) or {}).get('displayName') or NAME.get(i) or i


SAME = defaultdict(set)
for i in LISTED:
    if KIND[i] == 'app':
        SAME[label_of(i)].add(i)


def who(i):
    if KIND[i] == 'user':
        u = USERS.get(i) or {}
        c = {'text': D(label_of(i)), 'sub': D(u.get('userPrincipalName') or '')}
        if u.get('userType') == 'Guest':
            c['sub'] += ' · Guest'
        if synced(i):
            c['sub'] += ' · Synced from on-premises'
    elif KIND[i] == 'group':
        g = GROUPS[i]
        m, o = g.get('summary.membersCount'), g.get('summary.ownersCount')
        if m is None:
            c = {'text': D(label_of(i)), 'sub': 'Group'}
        else:
            fact(f'group.{i}', {'members': m, 'owners': o}, 'role_groups')
            c = {'text': D(label_of(i)), 'sub': f'Group · Members: {n(m)} · Owners: {n(o)}'}
    else:
        a = APPS.get(i) or {}
        pub = a.get('verifiedPublisher.displayName')
        home = a.get('appOwnerOrganizationId') == R.run['tenantId']
        kind = a.get('servicePrincipalCategory')
        sub = ['App details not in the collected data' if i not in APPS else 'Published by Microsoft' if microsoft(i)
               else D(kind) if kind in ('Managed Identity', 'Legacy Application') else 'Registered in this tenant' if home
               else f'Verified publisher: {D(pub)}' if pub else 'No verified publisher']
        if len(SAME[label_of(i)]) > 1 and a.get('appId'):
            sub.append(f'App ID {D(a["appId"])}')
        c = {'text': D(label_of(i)), 'sub': ' · '.join(sub)}
    if not enabled(i):
        c['status'] = 'Disabled'
    return c


def via(r):
    return f' through the group {D(r["via"])}' if r['via'] else ''


def run_text(i):
    """What puts an account, group or app at the first level, as HTML lines."""
    best = {}
    for r in run_roles[i]:
        best.setdefault((r['role'], r['via']), [r['name'], False])[1] |= r['active']
    out = []
    for (rid, v), (name, active) in sorted(best.items(), key=lambda x: (list(CONTROL_ROLES).index(x[0][0]), x[0][1] or '')):
        mark = '' if active else ' (members can activate)' if KIND[i] == 'group' else ' (can activate)' if held_now(i, 'run') else ''
        out.append(f'<b>{esc(D(name))}</b>{esc(via({"via": v}))}{mark}: {esc(CONTROL_ROLES[rid])}')
    for p in run_perms[i]:
        out.append(f'<b>{esc(D(p))}</b>: {esc(CONTROL_PERMISSIONS[p])}')
    return '<br>'.join(out)


def reasons(services):
    return ', '.join(dict.fromkeys(REASON.get(s, s) for s in services))


def tier_text(i, tier, limit=None):
    """The roles and permissions an account, group or app holds at a tier, as HTML lines."""
    roles, perms = at_tier(i, tier)
    best = {}
    for r in roles:
        best.setdefault(r['role'], [r['name'], False, r['role']])[1] |= r['active']
    def marks(active, rid):
        m = ([] if active or KIND[i] == 'app' else ['members can activate' if KIND[i] == 'group' else 'can activate'])
        m += ['privileged'] if tier == 0 and TIERS['roles'][rid].get('privileged') else []
        return f' ({", ".join(m)})' if m else ''

    out = [f'<b>{esc(D(nm))}</b>{marks(active, rid)}' + (f': {esc(reasons(TIERS["roles"][rid]["for"]))}' if tier == 0 else '')
           for nm, active, rid in sorted(best.values(), key=lambda x: (not x[1], x[0]))]
    if perms:
        out += [f'<b>{esc(D(v))}</b>{"" if api_id == GRAPH else f" ({esc(D(api))})"}: {esc(D(label))}' for api, v, label, _, _, api_id in perms]
    return '<br>'.join(out)


def order(i):
    return {'user': 0, 'group': 1, 'app': 2}[KIND[i]], not enabled(i), label_of(i).casefold(), i


# ================================================================ sections
run_users = [i for i in RUN if KIND[i] == 'user']
run_now = fact('run.accountsActive', sum(1 for i in run_users if held_now(i, 'run')), 'role_users + role_groups')
run_now_off = fact('run.accountsActiveDisabled', sum(1 for i in run_users if held_now(i, 'run') and not enabled(i)), 'role_users')
run_now_on = fact('run.accountsActiveEnabled', run_now - run_now_off, 'role_users')
run_pim = fact('run.accountsEligible', len(run_users) - run_now, 'eligible_users + eligible_group_users')
run_apps_quiet = fact('run.appsQuiet', sum(1 for i in RUN_APPS if quiet(i)), 'client_apps + role_apps')
run_apps_home = fact('run.appsOtherPublisher', sum(1 for i in RUN_APPS if (APPS.get(i) or {}).get('appOwnerOrganizationId') not in (R.run['tenantId'], None)),
                     'client_apps + role_apps')
pim_read = not R.IN['pim_not_read'].get('totalCount')
# The opening (2026-12-14: nobody reads a paragraph, and it used part of the page). The four levels are four cards across the
# page, each with its count, one sentence and a role most readers know. The box beside the title holds the first level's figures.
R.hero('Every account, group and app with admin access, in four levels by how far that access reaches.',
       scope=[('Accounts, now', n(run_now_on), f'Plus disabled accounts: {n(run_now_off)}'),
              ('Accounts, can activate', n(run_pim) if pim_read else 'Not read', 'Through Privileged Identity Management' if pim_read else 'Privileged Identity Management was not read for every account'),
              ('Apps', n(run_apps_n), f'From another publisher: {n(run_apps_home)}'),
              (f'Apps, no sign-in in {QUIET_DAYS} days', n(run_apps_quiet) if SIGN_INS['app'] else 'Not read',
               'Or none recorded' if SIGN_INS['app'] else 'No sign-in dates collected')])
R.S[-1]['scopeTitle'] = 'Who can run the tenant'
MEANS = {'run': ('Can change who holds admin roles, or sign in as someone who does.', 'Global Administrator'),
         'step': ('Can act as an app that can run the tenant, or add itself to a group that can.', 'Application Administrator'),
         'tier0': ('Other high-level access to accounts, groups, devices or security settings.', 'Intune Administrator'),
         'tier1': ('Manages or reads one service, such as Exchange, SharePoint or Teams.', 'Teams Administrator')}
ORDINAL = {'run': 'First level', 'step': 'Second level', 'tier0': 'Third level', 'tier1': 'Fourth level'}
R.kpis([{'kicker': ORDINAL[lv], 'value': n(TOTAL[LEVEL[lv]]), 'title': LEVEL[lv], 'foot': [MEANS[lv][0], f'Example: {D(MEANS[lv][1])}']}
        for lv in LEVELS])
R.add({'type': 'nav', 'items': [{'label': 'Can run the tenant', 'target': 'run'}, {'label': 'One step away', 'target': 'step'},
                                *([{'label': 'Admins’ PCs', 'target': 'pcs'}] if run_users else []),
                                {'label': 'Access to review', 'target': 'review'},
                                *([{'label': 'What each can reach', 'target': 'reach'}] if STEP | TIER0 | TIER1 else []),
                                {'label': 'Other Tier 0', 'target': 'tier0'},
                                {'label': 'Tier 1', 'target': 'tier1'}, {'label': 'Not checked', 'target': 'limits'}]}, 'nav')
R.add({'type': 'panels', 'kicker': 'Overview', 'title': 'Everyone with admin access, by how far it reaches', 'cols': 1, 'panels': [{
    'cols': [{'key': 'who', 'label': 'Who'}] + [{'key': lv, 'label': LEVEL[lv], 'n': True} for lv in LEVELS],
    'rows': [{'who': label, **{lv: n(len(MATRIX[label][lv])) for lv in LEVELS}} for label, _, _ in ROWS],
    'note': 'Each account, group and app counts once, at its highest level. Apps published by Microsoft are left out unless they can run the tenant.'}]}, 'overview')

# ---------------------------------------------------------------- diagram: who can run the tenant, and what lets them (picked 2026-12-11)
# Names on the left, the role or permission on the right, one line for each. It is the template's own diagram section, the one
# the app access report draws: the build places every bar and line, the page keeps one name's or one role's lines on a click.
DW, DAX, DRX, DBAR, DLINE, DROW, DGAP, DHEAD = 1000, 300, 694, 6, 4, 15, 3, 16
BUCKETS = ['Accounts, active now', 'Accounts, can activate', 'Groups', 'Apps']


def run_access(i):
    """The roles and permissions that put i at the first level, each with whether it is held now."""
    out = {}
    for r in run_roles[i]:
        out[r['name']] = out.get(r['name'], False) or r['active']
    out.update({p: True for p in run_perms[i]})
    return out


def bucket(i):
    return 3 if KIND[i] == 'app' else 2 if KIND[i] == 'group' else 0 if held_now(i, 'run') else 1


def place(show, ends_of, head_of, weight, now):
    """Where every bar and line of a diagram goes. show is the rows drawn, in order; ends_of(k) the numbers of the ends row k's
    lines go to, in order; head_of(k) the heading over its block; weight(k) how many accounts, groups or apps it stands for; and
    now(k, e) whether the line from k to e is held now."""
    users = defaultdict(list)
    for k in show:
        for e in ends_of(k):
            users[e].append(k)
    used = sorted(users)
    y, apps, heads, start, last = 0, [], [], {}, None
    for k in show:
        b = head_of(k)
        if b != last:
            y += DHEAD / 2 if last is not None else 0
            heads.append([round(y + DHEAD / 2, 1), b])
            y, last = y + DHEAD, b
        mine = ends_of(k)
        h = len(mine) * DLINE
        top = y + (max(h, DROW) - h) / 2
        apps.append([k, round(top, 1), h])
        for j, e in enumerate(mine):
            start[(k, e)] = top + j * DLINE + DLINE / 2
        y += max(h, DROW) + DGAP
    left = y - DGAP
    right = sum(max(len(users[e]) * DLINE, DROW) for e in used)
    H = max(left, right + DGAP * (len(used) - 1))
    gap = (H - right) / (len(used) - 1) if len(used) > 1 else 0
    y, areas, links = (0 if len(used) > 1 else (H - right) / 2), [], []
    for e in used:
        h = len(users[e]) * DLINE
        top = y + (max(h, DROW) - h) / 2
        areas.append([e, round(top, 1), h, n(sum(weight(k) for k in users[e]))])
        for j, k in enumerate(users[e]):
            links.append([k, e, round(start[(k, e)], 1), round(top + j * DLINE + DLINE / 2, 1), int(now(k, e))])
        y += max(h, DROW) + gap
    return {'h': round(H, 1), 'apps': apps, 'areas': areas, 'links': links, 'heads': heads}


def reach_diagram():
    role_name = {r['role']: r['name'] for i in RUN for r in run_roles[i]}
    why = {role_name[rid]: text for rid, text in CONTROL_ROLES.items() if rid in role_name}
    why.update(CONTROL_PERMISSIONS)
    held = {i: run_access(i) for i in RUN}
    access = [a for a in why if any(a in h for h in held.values())]  # roles first, then permissions, in the rules' own order
    ix = {a: k for k, a in enumerate(access)}
    rows = defaultdict(list)  # apps with the same name and the same access share a row, as in the app access diagram
    for i in sorted(RUN, key=order):
        rows[(KIND[i], label_of(i), tuple(sorted(held[i].items()))) if KIND[i] == 'app' else i].append(i)
    nodes = sorted(rows.values(), key=lambda ids: (bucket(ids[0]), sum(ix[a] for a in held[ids[0]]) / len(held[ids[0]]), -len(held[ids[0]]),
                                                   label_of(ids[0]).casefold(), ids[0]))
    fact('run.diagramRows', [{'name': label_of(ids[0]), 'count': len(ids)} for ids in nodes], 'run.list')

    def layout(kind):
        show = [k for k, ids in enumerate(nodes) if kind == 'all' or KIND[ids[0]] == kind]
        return place(show, lambda k: sorted((ix[a] for a in held[nodes[k][0]])), lambda k: BUCKETS[bucket(nodes[k][0])],
                     lambda k: len(nodes[k]), lambda k, e: held[nodes[k][0]][access[e]])

    def node(ids):
        i = ids[0]
        how = {True: 'Holds it now', False: 'Its members can activate it' if KIND[i] == 'group' else 'Can activate it'}
        seen_cells = list(dict.fromkeys(seen_cell(j) for j in ids))
        return {'label': D(label_of(i)), 'count': n(len(ids)) if len(ids) > 1 else None, 'sub': who(i).get('sub', '').split(' · App ID')[0],
                'rows': [{'k': KIND[i], 'r': ix[a], 'access': D(a), 'how': how[now], 'perm': {'html': esc(why[a])}, 'rw': ', '.join(seen_cells)}
                         for a, now in sorted(held[i].items(), key=lambda x: ix[x[0]])]}

    kinds = [('user', 'Accounts'), ('group', 'Groups'), ('app', 'Apps')]
    by_kind = {k: sum(1 for i in RUN if KIND[i] == k) for k, _ in kinds}
    fact('run.byAccess', {a: sum(1 for i in RUN if a in held[i]) for a in access}, 'run.list')
    detail = [{'key': 'how', 'label': 'Held'}, {'key': 'perm', 'label': 'What it allows'}, {'key': 'rw', 'label': 'Last sign-in'}]
    return {'type': 'sankey', 'kicker': 'Full control', 'title': 'Who can run the tenant',
            'sub': 'Each line joins an account, group or app to a role or permission that lets it run the tenant. Select a name or a role to keep '
                   'only its lines and see what it allows; select it again to clear.',
            'geom': {'w': DW, 'ax': DAX, 'rx': DRX, 'bar': DBAR, 'line': DLINE}, 'unit': 'Accounts, groups and apps',
            'legend': [{'label': 'Holds it now', 'color': 'var(--series-1)'}, {'label': 'Can activate it', 'color': 'var(--neutral-mark)'}],
            'views': [dict(key='all', label='Everyone', count=n(len(RUN)), **layout('all'))] +
                     [dict(key=k, label=label, count=n(by_kind[k]), **layout(k)) for k, label in kinds if by_kind[k]],
            'areas': [D(a) for a in access], 'apps': [node(ids) for ids in nodes],
            'appCols': [{'key': 'access', 'label': 'Role or permission'}] + detail, 'areaCols': [{'key': 'app', 'label': 'Name'}] + detail,
            'note': 'A line is blue when the role or permission is held now, and gray when an account, or a group’s members, has to activate it '
                    'first. Apps with the same name and the same access share one row, with their number after the name. The figure beside each '
                    'role or permission counts the accounts, groups and apps that hold it or can activate it.'}


if RUN:
    R.add(reach_diagram(), 'run')
run_panels = []
for kind, title, head in (('user', 'Accounts', 'Account'), ('group', 'Groups', 'Group'), ('app', 'Apps', 'App')):
    ids = sorted((i for i in RUN if KIND[i] == kind), key=lambda i: (kind == 'user' and not held_now(i, 'run'), *order(i)))
    if not ids:
        continue
    c = [{'key': 'who', 'label': head}, {'key': 'what', 'label': 'What lets it'}]
    if kind == 'user':
        c += [{'key': 'now', 'label': 'Role'}, {'key': 'managed', 'label': 'Cloud or synced'}]
    if kind != 'group':
        c.append({'key': 'last', 'label': 'Last sign-in'})
    p = {'kicker': f'{title}: {n(len(ids))}', 'cols': c,
         'rows': [{'who': who(i), 'what': {'html': run_text(i)}, 'now': 'Active' if held_now(i, 'run') else 'Can activate', 'managed': managed(i), 'last': seen_cell(i)} for i in ids]}
    if kind == 'group':
        p['note'] = ('Every member of a group gets its roles, or can activate them where the group itself has to. Accounts that can activate '
                     'membership are in the table above.')
    if kind == 'app':
        p['note'] = 'An app uses these permissions without a signed-in user.'
    run_panels.append(p)
fact('run.list', [{'id': i, 'name': label_of(i), 'kind': KIND[i]} for i in sorted(RUN, key=order)], 'levels')
R.add({'type': 'panels', 'kicker': 'Full control · the list', 'title': 'What each one holds, and when it last signed in' if RUN else 'Who can run the tenant',
       'cols': 1, 'panels': run_panels or [{'note': 'No account, group or app in the collected data.'}]}, 'run-list' if RUN else 'run')

step_ids = sorted(STEP, key=order)
both = fact('step.alreadyRun', sum(1 for i in RUN if STEPS[i]), 'levels')
fact('step.list', [{'name': label_of(i), 'kind': KIND[i], 'how': [t for _, t, *_ in STEPS[i]]} for i in step_ids], 'levels')
no_password = fact('step.appsNoPassword', len(RUN_APPS - TARGETS), 'run.apps')
R.add({'type': 'panels', 'kicker': 'Reach', 'title': 'Who is one step away', 'cols': 1, 'panels': [{
    'kicker': f'Accounts, groups and apps: {n(len(step_ids))}',
    'cols': [{'key': 'who', 'label': 'Name'}, {'key': 'how', 'label': 'How'}, {'key': 'last', 'label': 'Last sign-in'}],
    'rows': [{'who': who(i), 'how': {'html': '<br>'.join(esc(t) for _, t, *_ in STEPS[i])}, 'last': seen_cell(i)} for i in step_ids],
    'note': f'Accounts, groups and apps that can already run the tenant and also have one of these ways in: {n(both)}. They are listed above only. '
            'The publisher of an app from another organization can lock it so that no password can be added to it in this tenant. The collected data '
            'doesn’t show that setting, so those apps are counted as open.'
            + (f' Apps that can run the tenant and take no added password, being managed identities or Microsoft’s own: {n(no_password)}.' if no_password else '')}
    if step_ids else {'note': 'No account, group or app in the collected data.'}]}, 'step')

# ---------------------------------------------------------------- the PCs the first level uses, and who can send a script to them (2026-12-15)
# Intune runs scripts on joined PCs only, so the query leaves out registered ones and those Defender alone manages. A PC is listed when
# an account at the first level is its primary user, or when Intune recorded that account signing in to it.
def pc_users(pc):
    """{user id: {'primary', 'seen'}} for one PC: its primary user, and the sign-ins Intune's device report lists for it."""
    out = defaultdict(lambda: {'primary': False, 'seen': None})
    if pc.get('intuneDevice.primaryUser'):
        out[pc['intuneDevice.primaryUser']]['primary'] = True
    try:
        signed = json.loads(pc.get('intuneDevice.lastLoggedOnUserUPN') or '[]')
    except ValueError:
        sys.exit(f'The sign-in list of PC {pc.get("displayName")!r} is not in the form Intune documents, so it cannot be read')
    for x in signed:
        at = when(x.get('LastContact'))
        if at and (out[x['UserId']]['seen'] is None or at > out[x['UserId']]['seen']):
            out[x['UserId']]['seen'] = at
    return out


def script_ways(i):
    """How an account, group or app below the first level can send a script to a PC, as (held now, sentence)."""
    best = {}
    for r in ROLES[i]:
        if r['role'] == INTUNE_ADMINISTRATOR and wide(r):
            best[r['via']] = best.get(r['via'], False) or r['active']
    hold = {True: 'Holds ', False: 'Its members can activate ' if KIND[i] == 'group' else 'Can activate '}
    out = [(now, f'{hold[now]}Intune Administrator{f" through the group {D(v)}" if v else ""}') for v, now in sorted(best.items(), key=lambda x: (not x[1], x[0] or ''))]
    if KIND[i] == 'app' and SCRIPT_PERMISSION in graph_perms(i):
        out.append((True, f'Holds {D(SCRIPT_PERMISSION)}'))
    elif KIND[i] == 'app' and SCRIPT_PERMISSION_UNSURE in graph_perms(i):
        out.append((True, f'Holds {D(SCRIPT_PERMISSION_UNSURE)}. Microsoft’s pages differ on whether this permission is enough'))
    return out


pcs_n = fact('pcs.read', len(R.rows('joined_pcs')), 'joined_pcs')
PCS = []
for pc in R.rows('joined_pcs'):
    users = {i: x for i, x in pc_users(pc).items() if i in RUN and KIND[i] == 'user'}
    if users:
        PCS.append((pc, sorted(users.items(), key=lambda x: order(x[0]))))
PCS.sort(key=lambda x: (order(x[1][0][0]), (x[0].get('displayName') or '').casefold(), x[0]['id']))
SCRIPTERS = [i for i in sorted(LISTED - RUN, key=order) if script_ways(i)]


def used_by(users):
    def line(i, x):
        how = (['primary user'] if x['primary'] else []) + ([f'signed in {day(x["seen"])}'] if x['seen'] else [])
        return f'<b>{esc(D(label_of(i)))}</b>: {esc(", ".join(how))}'
    return '<br>'.join(line(i, x) for i, x in users)


if run_users:
    pc_accounts = fact('pcs.accounts', len({i for _, users in PCS for i, _ in users}), 'joined_pcs')
    fact('pcs.list', [{'pc': pc.get('displayName'), 'users': [label_of(i) for i, _ in users]} for pc, users in PCS], 'joined_pcs')
    fact('pcs.scripters', [{'name': label_of(i), 'kind': KIND[i], 'how': [t for _, t in script_ways(i)]} for i in SCRIPTERS], 'role_users + eligible_users + role_groups + api_assignments')
    panels = [{'kicker': f'PCs: {n(len(PCS))} · Accounts that use them: {n(pc_accounts)}',
               'cols': [{'key': 'pc', 'label': 'PC'}, {'key': 'who', 'label': 'Used by'}, {'key': 'last', 'label': 'Last check-in'}],
               'rows': [{'pc': {'text': D(pc.get('displayName') or 'No name'), 'sub': D(pc['joinType'])}, 'who': {'html': used_by(users)},
                         'last': day(when(pc.get('intuneDeviceLastContact')), none='No check-in recorded')} for pc, users in PCS],
               'note': 'Intune records the primary user and the sign-ins. A script runs the next time the PC checks in.'},
              {'kicker': f'Who can send a script to them, and can’t already run the tenant: {n(len(SCRIPTERS))}',
               **({'cols': [{'key': 'who', 'label': 'Name'}, {'key': 'how', 'label': 'How'}, {'key': 'last', 'label': 'Last sign-in'}],
                   'rows': [{'who': who(i), 'how': {'html': '<br>'.join(esc(t) for _, t in script_ways(i))}, 'last': seen_cell(i)} for i in SCRIPTERS]} if SCRIPTERS else {}),
               'note': ('Intune can be set to make a second admin approve each script. The collected data doesn’t show whether it is.' if SCRIPTERS else
                        'No account, group or app in the collected data.')}] if PCS else [{'note':
        'No account that can run the tenant is the primary user of a joined Windows PC in Intune, or recorded signing in to one.' if pcs_n else
        'The collected data has no joined Windows PC managed by Intune.'}]
    R.add({'type': 'panels', 'kicker': 'Through a PC', 'title': 'PCs used by accounts that can run the tenant', 'cols': 1,
           'sub': 'Intune can run a script on a joined PC with system rights, with nobody signed in. Being listed here doesn’t change anyone’s level.',
           'panels': panels}, 'pcs')

# ---------------------------------------------------------------- access to review, in cleanup order
EMERGENCY = (R.run.get('answers') or {}).get('emergencyAccounts')
confirmed = {i for i, u in USERS.items() if (u.get('userPrincipalName') or '').lower() in {e.lower() for e in EMERGENCY or []}}


def held(i):
    """Short names of what puts an account or app at the first two levels or in Tier 0, in that order."""
    roles, perms = at_tier(i, 0)
    return [*dict.fromkeys([*(r['name'] for r in run_roles[i]), *run_perms[i], *(what for _, _, what, _ in STEPS.get(i, [])),
                            *(r['name'] for r in roles), *(p[1] for p in perms)])]


high = RUN | STEP | TIER0
CLEANUP = [
    ('Disabled accounts that still hold Tier 0 roles', 'The roles return to use if the account is enabled again.',
     [i for i in high if KIND[i] == 'user' and not enabled(i)]),
    ('Accounts that can run the tenant and are synced from on-premises',
     'Whoever controls the on-premises account may be able to sign in as this one. Microsoft recommends cloud-only accounts for these roles.',
     [i for i in RUN if KIND[i] == 'user' and synced(i)]),
    (f'Apps that can run the tenant, with no sign-in in {QUIET_DAYS} days', 'The app keeps its access until its permissions or the app itself is removed.',
     [i for i in RUN_APPS if quiet(i)]),
    (f'Apps one step away, disabled or with no sign-in in {QUIET_DAYS} days', 'A disabled app keeps its permissions.',
     [i for i in STEP if KIND[i] == 'app' and (quiet(i) or not enabled(i))]),
    (f'Enabled accounts that can run the tenant, with no sign-in in {QUIET_DAYS} days',
     'Emergency access accounts are kept for when nobody else can sign in, so they normally look like this, and Microsoft recommends keeping at '
     'least two. ' + ('None are confirmed for this tenant yet, so check before changing anything here.' if EMERGENCY is None else
        f'Accounts the provider confirmed as emergency access, left out here: {n(fact("cleanup.emergency", len(confirmed), "run.json answers"))}.'),
     [i for i in RUN if KIND[i] == 'user' and enabled(i) and quiet(i) and i not in confirmed]),
    (f'Other enabled accounts with Tier 0 roles and no sign-in in {QUIET_DAYS} days', None,
     [i for i in (STEP | TIER0) if KIND[i] == 'user' and enabled(i) and quiet(i) and i not in confirmed]),
    (f'Other apps with Tier 0 access, disabled or with no sign-in in {QUIET_DAYS} days', None,
     [i for i in TIER0 if KIND[i] == 'app' and (quiet(i) or not enabled(i))]),
]
panels = []
for title, note, ids in CLEANUP:
    ids = sorted(ids, key=order)
    if not ids:
        continue
    panels.append({'kicker': f'{title}: {n(len(ids))}',
                   'cols': [{'key': 'who', 'label': 'Name'}, {'key': 'what', 'label': 'Access it holds or can activate'}, {'key': 'last', 'label': 'Last sign-in'}],
                   'rows': [{'who': who(i), 'what': ', '.join(esc(D(x)) for x in held(i)), 'last': seen_cell(i)} for i in ids],
                   **({'note': note} if note else {})})
fact('cleanup', {t: [label_of(i) for i in sorted(ids, key=order)] for t, _, ids in CLEANUP}, 'levels')
cleanup_n = fact('cleanup.total', len({i for _, _, ids in CLEANUP for i in ids}), 'levels')
R.add({'type': 'panels', 'kicker': f'In order · {n(cleanup_n)} accounts and apps', 'title': 'Access to review', 'cols': 1,
       'panels': panels or [{'note': 'Nothing in the collected data matches these conditions.' if all(SIGN_INS.values()) else
                             'Nothing in the collected data matches these conditions. Sign-in dates were not collected, so unused access is not shown.'}]},
      'review')


# ---------------------------------------------------------------- diagram: what each one can reach, at every level (2026-12-14)
# The first diagram ends at one result, so it only works for the first level. This one has several ends: names on the left under
# their level, and on the right the parts of the tenant their roles and permissions reach (PARTS, role_parts and permission_part
# at the top of this file). The accounts, groups and apps that can run the tenant reach every part, so they are a few rows with
# one line each; the first diagram names them.
RUN_ROWS = [('user', True, 'Accounts, active now'), ('user', False, 'Accounts, can activate'), ('group', True, 'Groups'),
            ('group', False, 'Groups, members can activate'), ('app', True, 'Apps')]
PINNED = ['all', 'runapps', 'rungroups']  # the ends that stay on top, in this order; other services stay last


def lines_of(i):
    """The parts of the tenant an account, group or app below the first level reaches: {part: {'now', 'via'}}."""
    out = {}

    def add(part, now, text):
        line = out.setdefault(part, {'now': False, 'via': []})
        line['now'] = line['now'] or now
        if text not in line['via']:
            line['via'].append(text)

    for active, _, what, target in STEPS.get(i, []):
        add('runapps' if target == 'apps' else 'rungroups', active, esc(D(what)))
    best = {}
    for r in ROLES[i]:
        if (role_tier(r['role']) or 0) <= 1 and r['role'] in TIERS['roles']:
            best.setdefault((r['role'], wide(r)), [r['name'], False])[1] |= r['active']
    for (rid, whole), (name, active) in sorted(best.items(), key=lambda x: (not x[1][1], x[1][0], not x[0][1])):
        for part, line in role_parts(TIERS['roles'][rid]).items():
            marks = [m for m, on in (('read only', line['read']), ('for part of the directory', not whole)) if on]
            add(part, active, f'{esc(D(name))}: {esc(reasons(line["areas"]))}' + (f' ({", ".join(marks)})' if marks else ''))
    for api, value, label, tier, service, api_id in sorted(PERMS[i], key=lambda x: (x[3] is None, x[3], x[1], x[0])):
        if tier in (0, 1):
            add(permission_part(value, service), True, f'{esc(D(value))}{"" if api_id == GRAPH else f" ({esc(D(api))})"}: {esc(D(label))}')
    if not out:  # a custom role whose rights the tier table has no area for
        add('other', held_now(i, 'tier0' if i in TIER0 else 'tier1'), 'A role the part list doesn’t place')
    return out


def parts_diagram():
    rows = []
    for kind, now, label in RUN_ROWS:
        ids = sorted((i for i in RUN if KIND[i] == kind and (kind == 'app' or held_now(i, 'run') == now)), key=order)
        if ids and (kind != 'app' or now):
            rows.append({'ids': ids, 'kind': kind, 'level': 'run', 'label': label, 'sub': 'Named under “Who can run the tenant”',
                         'lines': {'all': {'now': now, 'via': ['A role or permission listed under “Who can run the tenant”']}}, 'seen': '—'})
    merged = {}  # apps at the same level with the same name and the same lines share a row, as in the first diagram
    for lv in LEVELS[1:]:
        for i in sorted(SETS[lv], key=order):
            lines = lines_of(i)
            key = (lv, label_of(i), json.dumps(lines, sort_keys=True)) if KIND[i] == 'app' else i
            if key in merged:
                merged[key]['ids'].append(i)
                continue
            merged[key] = {'ids': [i], 'kind': KIND[i], 'level': lv, 'label': D(label_of(i)), 'lines': lines,
                           'sub': who(i).get('sub', '').split(' · App ID')[0]}
            rows.append(merged[key])
    for x in rows:
        x.setdefault('seen', ', '.join(dict.fromkeys(seen_cell(j) for j in x['ids'])))
    for lv in LEVELS:
        assert sum(len(x['ids']) for x in rows if x['level'] == lv) == len(SETS[lv]), lv

    # Fewer crossings: the parts are ordered by where the rows that reach them sit, and the rows inside each level and kind by
    # where their parts sit, a few times over, keeping the order with the fewest lines crossing.
    kinds = ['user', 'group', 'app']
    block = lambda x: (LEVELS.index(x['level']), kinds.index(x['kind']))
    used = [k for k, _, _ in PARTS if any(k in x['lines'] for x in rows)]
    ends = [k for k in PINNED if k in used] + [k for k in used if k not in PINNED]

    def crossings(rows, ends):
        at = {k: j for j, k in enumerate(ends)}
        links = [(j, at[k]) for j, x in enumerate(rows) for k in x['lines']]
        return sum(1 for a in range(len(links)) for b in range(a + 1, len(links)) if (links[a][0] - links[b][0]) * (links[a][1] - links[b][1]) < 0)

    def by_parts(rows, ends):
        at = {k: j for j, k in enumerate(ends)}
        return sorted(rows, key=lambda x: (block(x), sum(at[k] for k in x['lines']) / len(x['lines']), x['label'].casefold(), x['ids'][0]))

    rows = by_parts(rows, ends)
    best = (crossings(rows, ends), rows, ends)
    for _ in range(12):
        mean = {k: [j for j, x in enumerate(rows) if k in x['lines']] for k in ends}
        free = sorted((k for k in ends if k not in PINNED and k != 'other'), key=lambda k: (sum(mean[k]) / len(mean[k]), ends.index(k)))
        ends = [k for k in PINNED if k in used] + free + (['other'] if 'other' in used else [])
        rows = by_parts(rows, ends)
        c = crossings(rows, ends)
        if c < best[0]:
            best = (c, rows, ends)
    _, rows, ends = best
    at = {k: j for j, k in enumerate(ends)}

    def layout(kind):
        show = [j for j, x in enumerate(rows) if kind == 'all' or x['kind'] == kind]
        head = lambda j: LEVEL[rows[j]['level']] + (f' · {KIND_NAME[rows[j]["kind"]]}' if kind == 'all' and rows[j]['level'] != 'run' else '')
        return place(show, lambda j: sorted(at[k] for k in rows[j]['lines']), head, lambda j: len(rows[j]['ids']),
                     lambda j, e: rows[j]['lines'][ends[e]]['now'])

    def node(x):
        how = {True: 'Holds it now', False: 'Its members can activate it' if x['kind'] == 'group' else 'Can activate it'}
        return {'label': x['label'], 'count': n(len(x['ids'])) if len(x['ids']) > 1 or x['level'] == 'run' else None,
                'sub': ' · '.join(t for t in (LEVEL[x['level']] if x['level'] != 'run' else '', x['sub']) if t),
                'rows': [{'k': x['kind'], 'r': at[k], 'access': PART[k], 'perm': {'html': '<br>'.join(line['via'])}, 'how': how[line['now']], 'rw': x['seen']}
                         for k, line in sorted(x['lines'].items(), key=lambda kv: at[kv[0]])]}

    KIND_NAME = {'user': 'Accounts', 'group': 'Groups', 'app': 'Apps'}
    total = {k: sum(len(x['ids']) for x in rows if x['kind'] == k) for k in kinds}
    views = [dict(key=k, label=KIND_NAME[k], count=n(total[k]), **layout(k)) for k in kinds if total[k]]
    views.append(dict(key='all', label='Everyone', count=n(sum(total.values())), **layout('all')))
    fact('reach.rows', [{'name': x['label'], 'count': len(x['ids']), 'level': LEVEL[x['level']], 'kind': x['kind'], 'reaches': [PART[k] for k in x['lines']]}
                        for x in rows], 'levels')
    fact('reach.byKind', {**{KIND_NAME[k]: total[k] for k in kinds}, 'Everyone': sum(total.values())}, 'levels')
    fact('reach.byPart', {v['label']: {PART[ends[a[0]]]: int(a[3].replace(',', '')) for a in v['areas']} for v in views}, 'reach.rows')
    detail = [{'key': 'perm', 'label': 'Through'}, {'key': 'how', 'label': 'Held'}, {'key': 'rw', 'label': 'Last sign-in'}]
    return {'type': 'sankey', 'kicker': 'Every level', 'title': 'What each one can reach', 'faint': True,
            'sub': 'Each line joins an account, group or app to a part of the tenant its admin access reaches. Select a name or a part of the '
                   'tenant to keep only its lines and see the role or permission behind each one; select it again to clear.',
            'geom': {'w': DW, 'ax': DAX, 'rx': DRX, 'bar': DBAR, 'line': DLINE}, 'unit': 'Accounts, groups and apps',
            'legend': [{'label': 'Holds it now', 'color': 'var(--series-1)'}, {'label': 'Can activate it', 'color': 'var(--neutral-mark)'}],
            'views': views, 'areas': [PART[k] for k in ends], 'apps': [node(x) for x in rows],
            'appCols': [{'key': 'access', 'label': 'Reaches'}] + detail, 'areaCols': [{'key': 'app', 'label': 'Name'}] + detail,
            'note': 'Accounts, groups and apps that can run the tenant reach every part, so they are a few rows with one line each, and the '
                    'figures beside the other parts leave them out. A role has a line to each part where it can change something, or read '
                    'something the tier list places in Tier 0, such as BitLocker recovery keys; a role that only reads has a line to what it reads.'}


REACH = bool(STEP | TIER0 | TIER1)
if REACH:
    R.add(parts_diagram(), 'reach')


def tier_section(level, tier, kicker, title, note, sid):
    out = []
    for kind, head in (('user', 'Accounts'), ('group', 'Groups'), ('app', 'Apps')):
        ids = sorted((i for i in SETS[level] if KIND[i] == kind), key=order)
        if ids:
            out.append({'kicker': f'{head}: {n(len(ids))}',
                        'cols': [{'key': 'who', 'label': head[:-1]}, {'key': 'what', 'label': f'Tier {tier} roles and permissions'}]
                                + ([] if kind == 'group' else [{'key': 'last', 'label': 'Last sign-in'}]),
                        'rows': [{'who': who(i), 'what': {'html': tier_text(i, tier)}, 'last': seen_cell(i)} for i in ids]})
    if out:
        out[-1]['note'] = note
    R.add({'type': 'panels', 'kicker': kicker, 'title': title, 'cols': 1, 'panels': out or [{'note': 'No account, group or app in the collected data.'}]}, sid)


tier_section('tier0', 0, 'Identity and tenant', 'Other Tier 0 access',
             'Beside each role is what puts it in Tier 0. One right is enough: Global Reader and Security Reader are here because they can read '
             'BitLocker recovery keys, and Billing Administrator because it can change the organization’s details. “Privileged” marks the roles '
             'Microsoft itself labels privileged in its list of built-in roles.', 'tier0')
tier_section('tier1', 1, 'Service by service', 'Tier 1 access',
             'Accounts, groups and apps whose highest access manages or reads one service, such as Exchange, SharePoint, Teams or reports.', 'tier1')

# ---------------------------------------------------------------- limits
unknown_roles = sorted({r['name'] for i in LISTED for r in ROLES[i] if r['role'] not in TIERS['roles']})
limits = [{'what': 'Admin rights in Azure subscriptions, Intune’s own roles, Defender’s own roles and Exchange’s role groups', 'why': 'Only Microsoft Entra roles and app permissions are read here'},
          {'what': 'Control through a domain’s federation settings',
           'why': 'Roles and permissions that can change these are listed under Other Tier 0, without working out whose account they reach'},
          {'what': 'PCs that Intune doesn’t manage, and apps or settings sent to a PC in place of a script',
           'why': 'The PC section covers scripts on joined Windows PCs, with the users Intune records for each'},
          {'what': 'Whether a second admin has to approve an Intune script', 'why': 'Intune’s approval policies aren’t in the collected data'},
          {'what': 'Delegated permissions, which act as the signed-in user', 'why': 'They reach only what that user can already do'},
          {'what': 'Roles limited to part of the directory', 'why': 'A role held for one administrative unit isn’t in the collected role members. One that an account '
                                                                     'can activate for a unit is listed by its tier, not as running the tenant'},
          {'what': 'Accounts another admin could take over by resetting their password or sign-in methods, then activating a role',
           'why': 'Roles that can reset other accounts are listed by tier, without working out whose account each one reaches'},
          {'what': 'Whether activating a role needs approval or multifactor authentication', 'why': 'Privileged Identity Management’s role settings aren’t in the collected data'},
          {'what': 'A role that a group can activate while the group has no members, and a group that can activate membership of another group',
           'why': 'The collected data records what each account can activate, not what each group can'},
          {'what': 'Partner access from another organization’s tenant', 'why': 'Delegated admin relationships aren’t in this tenant’s role list'}]
if CUSTOM:
    tiers = '; '.join(f'{D(c["name"])} (Tier {c["tier"]})' if c['tier'] is not None else f'{D(c["name"])} (not in the tier list)' for c in CUSTOM)
    limits.append({'what': f'Who holds each custom role: {esc(tiers)}', 'why': 'The role’s rights are read; its active holders aren’t'})
elif (R.rows('custom_roles_read') or [{}])[0].get('status') != 'ok':
    limits.append({'what': 'Custom roles', 'why': 'The role definitions could not be read'})
if not pim_read:
    limits.append({'what': 'Roles and groups some accounts can activate', 'why': 'Privileged Identity Management was not read for every account'})
if not all(SIGN_INS.values()):
    missing = ' and '.join(k for k, ok in (('accounts', SIGN_INS['user']), ('apps', SIGN_INS['app'])) if not ok)
    limits.append({'what': f'Which {missing} have stopped signing in', 'why': 'The collected data has no sign-in dates for them. Microsoft provides those dates with Microsoft Entra ID P1'})
if unknown_roles:
    limits.append({'what': f'Roles the tier list doesn’t have: {esc(", ".join(D(r) for r in unknown_roles))}', 'why': 'Microsoft no longer lists them, so they have no tier here'})
retired_n = fact('retired.apps', sum(1 for i in RETIRED if not microsoft(i)), 'api_assignments')
untiered_n = fact('untiered.permissions', len(untiered), 'api_assignments')
untiered_on = ', '.join(sorted({D(api) for api, _ in untiered}, key=str.casefold))
below_n = fact('levels.below', sum(1 for i in LISTED - RUN - STEP - TIER0 - TIER1 if ROLES[i] or PERMS[i]), 'every role and permission query')
microsoft_n = fact('microsoft.leftOut', sum(1 for i in set(KIND) - LISTED if any(at_tier(i, 0)) or any(at_tier(i, 1))), 'role_apps + api_assignments')
R.add({'type': 'panels', 'kicker': 'Data limits', 'title': 'What this report doesn’t check', 'cols': 1, 'panels': [{
    'cols': [{'key': 'what', 'label': 'Not checked'}, {'key': 'why', 'label': 'Why'}], 'rows': limits,
    'note': f'Apps that still hold permissions on Azure AD Graph, which Microsoft has retired: {n(retired_n)}. Those permissions no longer work and are '
            f'left out. Permissions the tier list doesn’t have: {n(untiered_n)}{f", on these APIs: {esc(untiered_on)}" if untiered else ""}. Accounts, groups and '
            f'apps that hold only those or Tier 2 access, and aren’t listed: {n(below_n)}. Apps published by Microsoft with Tier 0 or Tier 1 access '
            f'that can’t run the tenant, left out: {n(microsoft_n)}.'}]}, 'limits')
started = when((R.rows('latest_run') or [{}])[0].get('startedAt'))
src = TIERS['source']
R.footer(f'One collection, from {day(started, none=R.as_of)}. Roles from each directory role’s members, roles and groups each account can activate from '
         'Privileged Identity Management, app permissions from each API’s assigned apps, owners from each app and group, '
         'and PCs with their users from Intune.',
         'Tiers come from an open-source classification of Microsoft’s enterprise access model, read on '
         f'{D(src["read"])}, and Microsoft’s list of what each built-in role can do. Can run the tenant and One step away are this report’s own '
         'levels, based on Microsoft’s text for each role and permission. The parts of the tenant under What each one can reach are this '
         'report’s own grouping of that classification’s areas.',
         'Apps published by Microsoft, unless they can run the tenant; nested groups, which Microsoft doesn’t support for groups that hold roles; '
         'the data limits above.')
R.write()
