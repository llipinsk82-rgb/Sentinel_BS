from sentinel_bs_shared.policy_control import PolicyDocumentV1
from sentinel_bs_hub.policy_control import classify_policy_risk

def p(**kw): return PolicyDocumentV1(**kw)

def test_risk_no_expansion_for_equal_or_restrictive_changes():
    base=p(allowed_commands=['hostname','uptime'])
    assert classify_policy_risk(base,base)=='no_expansion'
    assert classify_policy_risk(base,p(allowed_commands=['hostname']))=='no_expansion'

def test_risk_expands_for_command_feature_and_limit_increase():
    base=p(allowed_commands=['hostname'])
    assert classify_policy_risk(base,p(allowed_commands=['hostname','uptime']))=='expands_access'
    assert classify_policy_risk(p(),p(features={'exec':True}))=='expands_access'
    assert classify_policy_risk(p(),p(limits={'max_parallel_jobs':3}))=='expands_access'

def test_risk_high_for_privileged_or_broad_rw_root():
    base=p()
    assert classify_policy_risk(base,p(allowed_commands=[{'command':'systemctl','privileged':True}]))=='high_risk'
    assert classify_policy_risk(base,p(file_ops={'paths':[{'path':'/','access':'rw'}]}))=='high_risk'
