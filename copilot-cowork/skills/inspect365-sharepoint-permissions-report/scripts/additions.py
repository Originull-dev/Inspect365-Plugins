"""What the SharePoint permissions report adds beside each site's access (recipe 0.3.0):

1. A summary at the top of each site, and a Sites at a glance table: group privacy, Everyone in the organization,
   last activity, owners, guests and people granted access directly.
2. Public group sites open to everyone in the organization, first.
3. People granted access by name: granted directly, and site admins added one by one.
4. Guests: who, where, at what level, through what, and their last sign-in.
5. One tenant line: who can create Microsoft 365 groups.

Reads what access.Model already holds, each site's activity (the sharepoint-sites usage fields), guests' email,
account state and last sign-in (users), and d['groupCreation'], which build.py makes from the Group.Unified directory
setting (configuration-items), whether its endpoint was read (configuration-endpoints) and the groups' names.
"""
import datetime as dt
from collections import defaultdict

import access
from access import e, num, TIER_NAMES

INACTIVE_DAYS = 90  # the app's Inactive SharePoint Site finding and Microsoft's usage report both use 90 days


def guest_state(m, k):
    """The account column for a guest with no record in users: the mark the grant carries, or what is known."""
    p = m.people_reg[k]
    return 'Another organization' if p['otherOrg'] else (p['cant'] or 'not in Entra').capitalize().replace('entra', 'Entra')


def can_sign_in(m, k):
    p = m.people_reg[k]
    return not p['disabled'] and not p['cant']


def activity(s):
    """The newest of the site's own last activity and its team's, and whether that is older than 90 days."""
    dates = [x[:10] for x in (s.get('lastActivityDate'), s.get('entityActivity.lastActivityDate')) if x]
    last = max(dates) if dates else None
    refresh = (s.get('usageReport.reportRefreshDate') or '')[:10]
    if not refresh:
        return {'last': last, 'inactive': None, 'refresh': None}
    cutoff = (dt.date.fromisoformat(refresh) - dt.timedelta(days=INACTIVE_DAYS)).isoformat()
    return {'last': last, 'inactive': last is None or last < cutoff, 'refresh': refresh}


def place_name(sec):
    if sec.get('kind') == 'library':
        return f"library {sec.get('listTitle')}"
    return 'the site' if sec.get('isRootWeb') else f"subsite {sec.get('webTitle')}"


def site_facts(m, s, kind):
    """What the summary line, the glance table and the tenant-wide sections need for one site that was read."""
    sid = s['id']
    root = m.root(sid)
    acc = m.rows(root)
    vis = m.group_vis.get(s.get('entraGroup.id')) if kind in ('group', 'teams') else None
    org = acc['special']['org']
    owners = set()
    for r in acc['rows']:
        if r['tier'] == 3:
            owners |= {k for k in r['all'] if can_sign_in(m, k)}
    # the places with their own permissions: the site, subsites and libraries that don't inherit
    places = [root]
    libs_open = 0
    for sec in m.by_site[sid]:
        if sec is root or (sec.get('kind') == 'library' and sec.get('isSystemLibrary')):
            continue
        src, inh = m.effective(sec)
        if sec.get('kind') == 'library' and src and m.rows(src)['special']['org']:
            libs_open += 1
        if not inh:
            places.append(sec)
    guests, direct, admins = defaultdict(list), [], []
    for sec in places:
        for r in m.rows(sec)['rows']:
            for k in r['all']:
                if m.people_reg[k]['external'] or m.people_reg[k]['otherOrg']:
                    if k in r['people']:
                        how = r['name']
                    else:
                        how = r['name'] + ', through ' + access._join(
                            [m.group_label(gk) for gk in r['groups'] if k in m.group_reg[gk]['members']])
                    guests[k].append((sec, r, how))
            if r['kind'] == 'direct':
                direct += [(k, sec, r) for k in r['people']]
            elif r['kind'] == 'admin':
                admins += [(k, sec, r) for k in r['people']]
    return {'site': s, 'kind': kind, 'channel': m.channel_kind(s) if kind == 'channel' else None,
            'team': m.channel_team(s)[1] if kind == 'channel' else None, 'vis': vis, 'public': vis == 'Public', 'org': org,
            'org_tier': max((r['tier'] for r in org), default=None), 'owners': sorted(owners, key=lambda k: m.people_reg[k]['name'].lower()),
            'guests': guests, 'direct': direct, 'admins': admins, 'act': activity(s), 'libs_open': libs_open,
            'unique': len(places) - 1}


def names(m, keys, limit=3):
    keys = list(keys)
    shown = ', '.join(e(m.people_reg[k]['name']) for k in keys[:limit])
    return shown + (f' and {len(keys) - limit} more' if len(keys) > limit else '')


def group_text(f):
    if f['kind'] not in ('group', 'teams'):
        return f['channel'] if f['kind'] == 'channel' else 'Not found' if f['kind'] == 'orphanGroup' else 'No group'
    return f['vis'] or 'Not known'


def org_text(f):
    return TIER_NAMES[f['org_tier']] if f['org'] else 'No'


def activity_text(a, short=False):
    if a['refresh'] is None:
        return 'Not in the usage report'
    if a['last'] is None:
        return 'None recorded'
    return a['last']


def facts_html(m, f):
    """The site summary under the site's name."""
    a = f['act']
    direct_people = sorted({k for k, _, _ in f['direct']}, key=lambda k: m.people_reg[k]['name'].lower())
    owner_flag = ' <span class="flag">no owner</span>' if not f['owners'] else ' <span class="flag">one owner</span>' if len(f['owners']) == 1 else ''
    cells = [
        ('Teams channel' if f['kind'] == 'channel' else 'Microsoft 365 group', e(group_text(f)) + (' <span class="flag">and everyone in the organization</span>' if f['public'] and f['org'] else '')),
        ('Everyone in the organization', e(org_text(f))),
        ('Last activity', e(activity_text(a)) + (f' <span class="flag">none in {INACTIVE_DAYS} days</span>' if a['inactive'] else '')),
        ('Owners', f"{len(f['owners'])}{owner_flag}" + (f'<span class="sub">{names(m, f["owners"])}</span>' if f['owners'] else '')),
        ('Guests', f"{len(f['guests'])}" + (f'<span class="sub">{names(m, sorted(f["guests"], key=lambda k: m.people_reg[k]["name"].lower()))}</span>' if f['guests'] else '')),
        ('Granted directly', f"{len(direct_people)} {'person' if len(direct_people) == 1 else 'people'}"
         + (f'<span class="sub">{names(m, direct_people)}</span>' if direct_people else '')),
    ]
    return '<div class="facts">' + ''.join(f'<div><span class="legend">{k}</span><div class="fv">{v}</div></div>' for k, v in cells) + '</div>'


def glance_html(m, toc, facts):
    """Sites at a glance: every site the report lists, grouped by kind, one row each."""
    out = ['<p class="note">Every site in this report, one row each, grouped by what it is connected to. The name opens its section. '
           '<b>Everyone</b>: what everyone in the organization can do there. <b>Direct</b>: people granted access directly. <b>Broken inheritance</b>: '
           'libraries and subsites that no longer inherit their permissions from the site above them. A site whose permissions weren\'t read shows only that.</p>']
    for cat, label in access.CATEGORIES:
        rows = [x for x in toc if x[5] == cat]
        if not rows:
            continue
        out.append(f'<h4 class="tg">{label} ({len(rows)})</h4><div class="card"><table class="glance"><thead><tr><th>Site</th><th>Group</th>'
                   '<th>Everyone</th><th>Last activity</th><th class="num">Owners</th><th class="num">Guests</th>'
                   '<th class="num">Direct</th><th class="num">Broken inheritance</th></tr></thead><tbody>')
        for a_id, n, st, everyone, own, _ in rows:
            f = facts.get(a_id)
            link = f'<a href="#{a_id}">{e(n)}</a>'
            if f and f['team']:
                link += f'<span class="sub">Channel of {e(f["team"])}</span>'
            if not f:
                out.append(f'<tr><td>{link}</td><td colspan="7"><span class="empty">Permissions unknown ({e(st)})</span></td></tr>')
                continue
            a = f['act']
            n_direct = len({k for k, _, _ in f['direct']})
            out.append(
                f'<tr><td>{link}</td>'
                f'<td>{e(group_text(f))}{"<span class=\"flag\" style=\"margin-left:4px\">+ everyone</span>" if f["public"] and f["org"] else ""}</td>'
                f'<td>{e(org_text(f)) if f["org"] else ""}</td>'
                f'<td>{e(activity_text(a))}{"<span class=\"flag\">90+ days</span>" if a["inactive"] and a["last"] else ""}</td>'
                f'<td class="num">{"<b>" if len(f["owners"]) <= 1 else ""}{len(f["owners"])}{"</b>" if len(f["owners"]) <= 1 else ""}</td>'
                f'<td class="num">{len(f["guests"]) or ""}</td><td class="num">{n_direct or ""}</td>'
                f'<td class="num">{f"<span class=\"uq\">{own}</span>" if own else ""}</td></tr>')
        out.append('</tbody></table></div>')
    return ''.join(out)


def public_org_html(m, facts, anchors, open_sites):
    rows = sorted((f for f in facts.values() if f['public'] and f['org']), key=lambda f: (-f['org_tier'], f['site'].get('displayName', '').lower()))
    other = open_sites - len(rows)
    out = [f'<section id="public-org"><div class="wrap"><h2>Public group sites open to everyone in the organization ({len(rows)})</h2>'
           '<p class="note">A public Microsoft 365 group\'s site gives Everyone except external users a place in its Members group, so every '
           'member account in the organization can open everything on the site that inherits its permissions, and find it in search and '
           f'Copilot. On these sites that grant is still there. Each site\'s own section names the group and the level.</p>']
    if rows:
        out.append('<div class="card"><table><thead><tr><th>Site</th><th>Everyone can</th><th class="num">Libraries open to everyone</th>'
                   '<th>Last activity</th><th>Owners</th></tr></thead><tbody>')
        for f in rows:
            s = f['site']
            out.append(f'<tr><td><a href="#{anchors[s["id"]]}">{e(s.get("displayName"))}</a><span class="sub">{e(m.kind_label(s, f["kind"]))}</span></td>'
                       f'<td>{e(TIER_NAMES[f["org_tier"]].lower())}</td><td class="num">{f["libs_open"]}</td>'
                       f'<td>{e(activity_text(f["act"]))}</td><td>{names(m, f["owners"]) or "<b>None</b>"}</td></tr>')
        out.append('</tbody></table></div>')
    else:
        out.append('<p class="empty">None.</p>')
    if other > 0:
        out.append(f'<p class="note">{other} more {"site is" if other == 1 else "sites are"} open to everyone in the organization in other ways, '
                   'such as a grant someone added to a Visitors group. Sites at a glance marks them, and each says how in its section.</p>')
    return ''.join(out) + '</div></section>'


def owners_html(m, facts, anchors):
    rows = sorted((f for f in facts.values() if len(f['owners']) <= 1),
                  key=lambda f: (len(f['owners']), (f['site'].get('displayName') or '').lower()))
    out = [f'<section id="owners"><div class="wrap"><h2>Sites with one owner or none ({len(rows)})</h2>'
           '<p class="note">Owners here are the people who can manage a site and decide who gets in: its site admins, its Owners group, '
           'and anyone granted Full Control, counting only accounts that can sign in. On a group or team site they include the group\'s owners; '
           'on a channel site, the channel\'s owners.</p>']
    if rows:
        out.append('<div class="card"><table><thead><tr><th>Site</th><th>What it is</th><th>Owner</th></tr></thead><tbody>')
        for f in rows:
            s = f['site']
            out.append(f'<tr><td><a href="#{anchors[s["id"]]}">{e(s.get("displayName"))}</a></td>'
                       f'<td>{e(m.kind_label(s, f["kind"]))}</td><td>{names(m, f["owners"]) or "<b>None</b>"}</td></tr>')
        out.append('</tbody></table></div>')
    else:
        out.append('<p class="empty">None.</p>')
    return ''.join(out) + '</div></section>'


def by_name_html(m, facts, anchors):
    direct = [(k, f, sec, r) for f in facts.values() for k, sec, r in f['direct']]
    direct.sort(key=lambda x: (-x[3]['tier'], m.people_reg[x[0]]['name'].lower(), (x[1]['site'].get('displayName') or '').lower()))
    admins = defaultdict(list)
    for f in facts.values():
        for k, sec, r in f['admins']:
            admins[k].append(f)
    out = [f'<section id="by-name"><div class="wrap"><h2>People granted access by name</h2>'
           '<p class="note">Access given to a person rather than to a group. It stays when the person changes role, and it is easy to miss, '
           'because a site\'s membership lists don\'t show it.</p>'
           f'<h3>Granted directly ({len(direct)} {"grant" if len(direct) == 1 else "grants"}, {len({x[0] for x in direct})} people)</h3>'
           '<p class="note">A person added to a site, subsite or library with a permission level of their own, outside its groups. Full Control first.</p>']
    if direct:
        out.append('<div class="card"><table><thead><tr><th>Person</th><th>Level</th><th>Where</th></tr></thead><tbody>')
        for k, f, sec, r in direct:
            s = f['site']
            out.append(f'<tr><td>{access.person_html(m, k)}</td><td>{e(r["level"])}<span class="sub">{e(TIER_NAMES[r["tier"]])}</span></td>'
                       f'<td><a href="#{anchors[s["id"]]}">{e(s.get("displayName"))}</a><span class="sub">{e(place_name(sec))}</span></td></tr>')
        out.append('</tbody></table></div>')
    else:
        out.append('<p class="empty">None.</p>')
    out.append(f'<h3>Site admins added by name ({len(admins)} people)</h3>'
               '<p class="note">Site admins have Full Control on everything in the site, including libraries with broken inheritance. On a group '
               'or team site the group\'s owners are site admins as a group; these are people added one by one.</p>')
    if admins:
        out.append('<div class="card"><table><thead><tr><th>Person</th><th class="num">Sites</th><th>Which</th></tr></thead><tbody>')
        for k in sorted(admins, key=lambda k: (-len(admins[k]), m.people_reg[k]['name'].lower())):
            sites = sorted({f['site']['id']: f for f in admins[k]}.values(), key=lambda f: (f['site'].get('displayName') or '').lower())
            links = ', '.join(f'<a href="#{anchors[f["site"]["id"]]}">{e(f["site"].get("displayName"))}</a>' for f in sites)
            cell = links if len(sites) <= 6 else f'<details><summary>Show the {len(sites)} sites</summary>{links}</details>'
            out.append(f'<tr><td>{access.person_html(m, k)}</td><td class="num">{len(sites)}</td><td>{cell}</td></tr>')
        out.append('</tbody></table></div>')
    else:
        out.append('<p class="empty">None.</p>')
    return ''.join(out) + '</div></section>'


def guest_address(m, k, u):
    """The guest's own email address, not the #EXT# sign-in name the tenant gives them."""
    if u.get('mail'):
        return u['mail']
    upn = m.people_reg[k]['upn'] or ''
    if '#EXT#' in upn:
        local = upn.split('#EXT#')[0]
        i = local.rfind('_')
        return local[:i] + '@' + local[i + 1:] if i > 0 else local
    return upn


def guests_html(m, facts, anchors, read_at):
    per = defaultdict(list)
    for f in facts.values():
        for k, hits in f['guests'].items():
            per[k].append((f, hits))
    out = [f'<section id="guests"><div class="wrap"><h2>Guests ({len(per)})</h2>'
           '<p class="note">People from outside the organization who can open a site or library here, where, at what level and how. '
           f'Account and last sign-in from Microsoft Entra, read {e(read_at)}. Microsoft has kept the last successful sign-in only since '
           'December 2023, so "None recorded" can mean no sign-in since then. An outside member of a shared channel has no guest account '
           'in this tenant and is marked Another organization.</p>']
    if not per:
        return ''.join(out) + '<p class="empty">No guest can open a site or library in this report.</p></div></section>'
    out.append('<div class="card"><table class="guests"><thead><tr><th style="width:22%">Guest</th><th style="width:14%">Account</th>'
               '<th style="width:22%">Where</th><th style="width:12%">Level</th><th>How</th></tr></thead><tbody>')
    for k in sorted(per, key=lambda k: m.people_reg[k]['name'].lower()):
        u = m.users.get(m.people_reg[k].get('oid')) or {}
        state = ('Disabled' if u.get('accountEnabled') is False else 'Enabled') if u else guest_state(m, k)
        if u.get('externalUserState') == 'PendingAcceptance':
            state += ', invitation not accepted'
        last = (u.get('lastSuccessfulSignInDateTime') or '')[:10] or ('not known here' if m.people_reg[k]['otherOrg'] else 'None recorded')
        first = True
        for f, hits in sorted(per[k], key=lambda x: (x[0]['site'].get('displayName') or '').lower()):
            s = f['site']
            by_place = defaultdict(list)
            for sec, r, how in hits:
                by_place[sec['id']].append((sec, r, how))
            for items in by_place.values():
                sec = items[0][0]
                top = max(items, key=lambda x: x[1]['tier'])[1]
                hows = sorted({h for _, _, h in items})
                who = (f'{e(m.people_reg[k]["name"])}<span class="sub">{e(guest_address(m, k, u))}</span>' if first else '')
                acct = (f'{e(state)}<span class="sub">Last sign-in {e(last)}</span>' if first else '')
                out.append(f'<tr><td>{who}</td><td>{acct}</td>'
                           f'<td><a href="#{anchors[s["id"]]}">{e(s.get("displayName"))}</a><span class="sub">{e(place_name(sec))}</span></td>'
                           f'<td>{e(top["level"])}<span class="sub">{e(TIER_NAMES[top["tier"]])}</span></td><td>{"<br>".join(e(h) for h in hows)}</td></tr>')
                first = False
    out.append('</tbody></table></div>')
    return ''.join(out) + '</div></section>'


def tenant_parts(d):
    """Who can create Microsoft 365 groups, from the Group.Unified directory setting, as plain text. d['groupCreation'] holds
    the setting ('setting', None when the tenant has none), whether its endpoint was read ('endpoint') and the allowed
    group's name and member count ('allowedGroup')."""
    gc = d.get('groupCreation')
    if not gc:
        return None
    read = gc.get('readAt') or ''
    tail = ('Admins in some roles can still create groups. Communication sites and other sites with no group follow SharePoint\'s own '
            'site creation setting, which this report can\'t see.')
    if (gc.get('endpoint') or {}).get('status') != 'ok':
        return {'who': "not known: the tenant's group settings weren't read.", 'short': 'Not known', 'tail': '', 'read': ''}
    vals = {v['name']: v['value'] for v in ((gc.get('setting') or {}).get('payload') or {}).get('values', [])}
    if not vals or str(vals.get('EnableGroupCreation', 'true')).lower() == 'true':
        who, short = 'everyone in the organization (Microsoft\'s default).', 'Everyone'
    elif vals.get('GroupCreationAllowedGroupId'):
        g = gc.get('allowedGroup')
        if g:
            n = g.get('summary.membersCount')
            short = g.get('displayName') or vals['GroupCreationAllowedGroupId']
            who = f"only members of {short}" + (f" ({num(n, 'member')})" if isinstance(n, int) else '') + '.'
        else:
            short = 'One group'
            who = f"only members of the group {vals['GroupCreationAllowedGroupId']}, which isn't in the tenant's groups (it may have been deleted)."
    else:
        who, short = 'only admins in some roles.', 'Admins only'
        tail = tail.split('. ', 1)[1]
    return {'who': who, 'short': short, 'tail': tail, 'read': read}


def tenant_line(d):
    t = tenant_parts(d)
    if not t:
        return ''
    return (f'<p class="tenant"><b>Who can create Microsoft 365 groups</b>, and with them new Teams and group sites: {e(t["who"])} {e(t["tail"])}'
            + (f' <span class="sub" style="display:inline">Read {e(t["read"])}.</span>' if t['read'] else '') + '</p>')


# The Explorer: the same facts as page data. Places are [site id, place name, 's'|'w'|'l', securable id] so a row can open them.
def _place(f, sec):
    kind = 'l' if sec.get('kind') == 'library' else 's' if sec.get('isRootWeb') else 'w'
    return [f['site']['id'], place_name(sec), kind, sec['id']]


def explorer_site(f, person):
    """What one site's page and the Overview pages need, beside what the Explorer already holds."""
    a = f['act']
    return {'tm': f['team'], 'gt': group_text(f), 'pubOrg': int(bool(f['public'] and f['org'])), 'ow': [person(k) for k in f['owners']],
            'act': [a['last'], None if a['inactive'] is None else int(a['inactive']), a['refresh']]}


def explorer_tenant(m, d, facts, person):
    """Guests, people granted access directly, site admins added by name, and who can create groups, for the whole tenant."""
    direct = [(k, f, sec, r) for f in facts for k, sec, r in f['direct']]
    direct.sort(key=lambda x: (-x[3]['tier'], m.people_reg[x[0]]['name'].lower(), (x[1]['site'].get('displayName') or '').lower()))
    admins = defaultdict(dict)
    for f in facts:
        for k, sec, r in f['admins']:
            admins[k][f['site']['id']] = (f['site'].get('displayName') or '').lower()
    per = defaultdict(list)
    for f in facts:
        for k, hits in f['guests'].items():
            per[k].append((f, hits))
    guests = []
    for k in sorted(per, key=lambda k: m.people_reg[k]['name'].lower()):
        u = m.users.get(m.people_reg[k].get('oid')) or {}
        state = ('Disabled' if u.get('accountEnabled') is False else 'Enabled') if u else guest_state(m, k)
        if u.get('externalUserState') == 'PendingAcceptance':
            state += ', invitation not accepted'
        rows = []
        for f, hits in sorted(per[k], key=lambda x: (x[0]['site'].get('displayName') or '').lower()):
            by_place = defaultdict(list)
            for sec, r, how in hits:
                by_place[sec['id']].append((sec, r, how))
            for items in by_place.values():
                top = max(items, key=lambda x: x[1]['tier'])[1]
                rows.append(_place(f, items[0][0]) + [top['level'], top['tier'], sorted({h for _, _, h in items})])
        guests.append({'p': person(k), 'mail': guest_address(m, k, u), 'state': state,
                       'last': (u.get('lastSuccessfulSignInDateTime') or '')[:10] or ('not known here' if m.people_reg[k]['otherOrg'] else 'None recorded'), 'rows': rows})
    return {'inactiveDays': INACTIVE_DAYS, 'read': (d.get('_meta') or {}).get('extrasRead') or '',
            'direct': [[person(k)] + _place(f, sec) + [r['level'], r['tier']] for k, f, sec, r in direct],
            'admins': [[person(k), [sid for sid, _ in sorted(v.items(), key=lambda x: x[1])]]
                       for k, v in sorted(admins.items(), key=lambda x: (-len(x[1]), m.people_reg[x[0]]['name'].lower()))],
            'guests': guests, 'groupCreation': tenant_parts(d)}


CSS = """
.strip>div{flex:1 1 18%;min-width:130px;border-bottom:1px solid var(--row)}
.facts{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));margin-top:12px;background:var(--paper);border:1px solid var(--rule);border-radius:2px}
.facts>div{padding:8px 12px;border-right:1px solid var(--row)}
.facts>div:last-child{border-right:0}
.facts .legend{margin-top:0}
.fv{font-size:13px;font-weight:600;margin-top:3px}
.fv .sub{font-weight:400}
.fv .flag{margin-left:4px}
.tenant{margin-top:14px;font-size:13px;max-width:104ch}
table.glance td{white-space:nowrap}
table.glance td,table.glance th{padding-right:8px}
table.glance th{white-space:normal;vertical-align:bottom}
table.glance td:first-child{white-space:normal;width:28%}
.uq{color:var(--flag);font-weight:700}
table.guests{table-layout:fixed}
table.guests td{overflow-wrap:anywhere}
"""
