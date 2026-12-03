"""The publisher wrapper must preserve GitWorkspace's bounded timeout API."""

import pytest

from pipeline.sources.legacy.git_workspace import GitWorkspace
from pipeline.sources.legacy.nvidia_md import NVIDIA_REPO, NvidiaGitWorkspace


@pytest.mark.asyncio
@pytest.mark.parametrize("timeout", [120, 3600])
async def test_nvidia_forwards_timeout_and_retains_transport_guards(tmp_path, monkeypatch, timeout):
    calls = []

    async def capture(self, *args, check=True, timeout=120):
        calls.append((args, check, timeout))
        return 0, "synthetic"

    monkeypatch.setattr(GitWorkspace, "_run", capture)
    workspace = NvidiaGitWorkspace(NVIDIA_REPO, tmp_path, name="synthetic")
    assert await workspace._run("clone", check=False, timeout=timeout) == (0, "synthetic")
    assert calls == [
        (
            ("-c", "http.followRedirects=false", "-c", "protocol.file.allow=never", "clone"),
            False,
            timeout,
        )
    ]
