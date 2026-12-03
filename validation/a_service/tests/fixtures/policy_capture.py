"""Synthetic CAC-template HTML; not a real regulation or human label."""


def policy_html(*, version: int = 1) -> bytes:
    return f"""<!DOCTYPE html><html lang="zh"><head><meta charset="UTF-8"/>
      <title>Synthetic page title, not the article title</title></head><body>
      <nav>Unrelated navigation</nav><div class="main">
      <div class="main-title"><h1 class="title">合成测试政策标题</h1>
      <div class="info"><span id="pubtime">2026年01月01日 15:00</span>
      <span id="source">来源： Synthetic Publisher</span></div></div>
      <div class="main-content"><DIV id=BodyLabel>
      <p>合成测试条款 v{version}，不代表真实政策。</p>
      <p>仅测试文本提及 CVE-2026-12345，不据此建立漏洞档案。</p>
      <pre>    synthetic_code()</pre><script>synthetic_unsafe()</script>
      <iframe src="http://127.0.0.1/secret"></iframe></DIV>
      <div class="zwfenye"></div></div></div>
      <footer>Unrelated footer</footer></body></html>""".encode()
