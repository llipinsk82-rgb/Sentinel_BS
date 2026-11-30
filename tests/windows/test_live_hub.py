import os
import pytest
from sentinel_bs_hub.panel.policy_security import PolicyManagerSecuritySettings


@pytest.mark.skipif(os.name != "nt", reason="Windows isolated Hub")
def test_windows_hub_refuses_posix_authority_configuration():
    assert PolicyManagerSecuritySettings.from_values(mode="off").mode == "off"
    with pytest.raises(ValueError, match="isolated mode"):
        PolicyManagerSecuritySettings.from_values(mode="enabled")
    with pytest.raises(ValueError, match="isolated mode"):
        PolicyManagerSecuritySettings.from_values(mode="off", signing_key_file="authority.key")
