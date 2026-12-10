"""Optional external cron entry point; run once per minute."""
import os, urllib.request
url=os.environ['OWL_BASE_URL'].rstrip('/')+'/internal/scheduler'
if not url.startswith('https://'):raise ValueError('HTTPS required')
req=urllib.request.Request(url, data=b'', headers={'Authorization':'Bearer '+os.environ['SCHEDULER_TOKEN']},method='POST')
with urllib.request.urlopen(req,timeout=120) as response:print(response.read().decode())
