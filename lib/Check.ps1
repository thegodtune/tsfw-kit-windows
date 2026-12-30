# The self-check: every installed layer, one line per problem (none = fine).

function Invoke-KitCheck {
  $c = Read-KitConfig
  $have = @()
  if ($c.PSObject.Properties['components']) { $have = @($c.components) }
  $bad = @()
  if ($have -contains 'extension-guard') { $bad += Test-ExtensionGuard }
  if ($have -contains 'policies') { $bad += Test-BrowserPolicies }
  if ($have -contains 'hosts') { $bad += Test-Hosts }
  if ($have -contains 'dns-guard') { $bad += Test-DnsGuard }
  if ($have -contains 'tor-guard') { $bad += Test-TorGuard }
  if ($have -contains 'nsfw-guard') { $bad += Test-NsfwGuard }
  if ($have -contains 'egress-guard') { $bad += Test-EgressGuard }
  if ($have -contains 'agents') { $bad += Test-AgentsRequest }
  if ($have -contains 'check-task') { $bad += Test-CheckTask }
  return $bad
}
