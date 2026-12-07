import html
import json


def build_json_report(result: dict) -> str:
    """Return the assessment as a downloadable JSON document."""
    return json.dumps(result, indent=2, ensure_ascii=False)


def build_html_report(result: dict) -> str:
    """Build an HTML report without interpreting CSS braces as format fields."""
    rows = []
    for item in result.get("headers", []):
        rows.append(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
                html.escape(str(item.get("header", ""))),
                html.escape(str(item.get("status", ""))),
                html.escape(str(item.get("severity", ""))),
                html.escape(str(item.get("value", ""))),
                html.escape(str(item.get("recommendation", ""))),
            )
        )

    template = """<!doctype html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security Header Report</title>
<style>
body {{font-family:Arial,sans-serif;background:#0b1220;color:#e8eef8;padding:32px}}
.card {{background:#142238;padding:20px;border-radius:12px;margin-bottom:20px}}
table {{border-collapse:collapse;width:100%;background:#142238}}
th,td {{padding:12px;border:1px solid #31445e;text-align:left}}
th {{background:#203650}}
small {{color:#9fb0c7}}
</style>
</head>
<body>
<h1>Web Security Header Analyzer</h1>
<div class="card">
<h2>Assessment summary</h2>
<p><b>Target:</b> __TARGET__</p>
<p><b>Final URL:</b> __FINAL__</p>
<p><b>Checked:</b> __CHECKED__</p>
<p><b>HTTP status:</b> __STATUS__</p>
<p><b>Security score:</b> __SCORE__/100</p>
<small>__NOTE__</small>
</div>
<h2>Header findings</h2>
<table>
<thead><tr><th>Header</th><th>Status</th><th>Severity</th><th>Value</th><th>Recommendation</th></tr></thead>
<tbody>__ROWS__</tbody>
</table>
<p><small>Header presence alone does not guarantee a secure configuration. Review recommendations against application requirements.</small></p>
</body>
</html>"""

    replacements = {
        "__TARGET__": html.escape(str(result.get("target_url", "Not supplied"))),
        "__FINAL__": html.escape(str(result.get("final_url", "Not supplied"))),
        "__CHECKED__": html.escape(str(result.get("checked_at", "Not supplied"))),
        "__STATUS__": html.escape(str(result.get("status_code", "Unknown"))),
        "__SCORE__": html.escape(str(result.get("score", "Unknown"))),
        "__NOTE__": html.escape(str(result.get("scope_note", ""))),
        "__ROWS__": "".join(rows),
    }
    for placeholder, value in replacements.items():
        template = template.replace(placeholder, value)
    return template
