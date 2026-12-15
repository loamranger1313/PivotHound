"""Social profile URL target.

One public fetch of the page (redirects followed, no login, size-capped) plus at most
one platform API call when a free no-login API already exists (GitHub, GitLab, Reddit,
Mastodon, YouTube oEmbed). Parsing lives in profileurl.PLATFORMS.
"""
import profileurl as U
from osintlib import source

def _summ(d):
    if not isinstance(d, dict):
        return "- no profile data"
    if d.get("skipped"):
        return "- " + str(d.get("reason") or "skipped")
    lines = [f"- **platform**: {d.get('platform') or 'unknown'} ({d.get('kind') or '?'})"]
    if d.get("username"):
        lines.append(f"- **handle**: `{d['username']}`")
    elif d.get("candidate_username"):
        lines.append(f"- **possible handle** (low confidence, unrecognized site): `{d['candidate_username']}`")
    if d.get("numeric_id"):
        lines.append(f"- **numeric id** (not pivoted as a username): `{d['numeric_id']}`")
    if d.get("channel_id"):
        lines.append(f"- **channel id** (not pivoted as a username): `{d['channel_id']}`")
    if d.get("display_name"):
        lines.append(f"- **display name**: {d['display_name']}")
    if d.get("bio"):
        lines.append(f"- **bio**: {str(d['bio'])[:400]}")
    if d.get("avatar_url"):
        lines.append(f"- **avatar**: {d['avatar_url']}")
    if d.get("website"):
        lines.append(f"- **website**: {d['website']}")
    if d.get("location"):
        lines.append(f"- **location**: {d['location']}")
    if d.get("emails"):
        lines.append("- **emails**: " + ", ".join(d["emails"][:10]))
    if d.get("phones"):
        lines.append("- **phones**: " + ", ".join(d["phones"][:6]))
    if d.get("outbound_links"):
        lines.append("- **outbound links**:")
        lines += [f"  - {u}" for u in d["outbound_links"][:15]]
    if d.get("login_wall"):
        lines.append("- login wall: the public page asked for a sign-in, so metadata behind it was not collected")
    if d.get("page_error"):
        lines.append(f"- page fetch: {d['page_error']}")
    lines.append(f"- **url**: {d.get('profile_url') or d.get('submitted_url')}")
    return "\n".join(lines)

@source("social_profile_url", "profile_page", summ=_summ)
def _(c):
    return U.investigate(c.v)
