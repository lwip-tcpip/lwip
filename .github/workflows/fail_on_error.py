#!/usr/bin/env python3

import json
import sys

# Return whether SARIF file contains error-level results
def codeql_sarif_contain_error(filename):
    with open(filename, 'r') as f:
        s = json.load(f)

    for run in s['runs']:
        results = run.get('results')
        if not isinstance(results, list):
            raise ValueError('SARIF run is missing a results array')

        tool = run['tool']
        driver_rules = tool['driver'].get('rules')
        extensions = tool.get('extensions', [])

        for res in results:
            rule = res.get('rule', {})
            component = rule.get('toolComponent', {})
            if 'index' in component:
                extension_index = component['index']
                if not 0 <= extension_index < len(extensions):
                    raise ValueError('Invalid SARIF rule tool component index')
                rules_metadata = extensions[extension_index].get('rules')
            elif 'guid' in component:
                raise ValueError('Cannot resolve SARIF tool component by GUID')
            elif driver_rules or 'toolComponent' in rule:
                rules_metadata = driver_rules
            elif len(extensions) == 1:
                # Older reports omit the component when only one extension supplies rules.
                rules_metadata = extensions[0].get('rules')
            else:
                raise ValueError('Cannot identify SARIF rule metadata')

            rule_index = res.get('ruleIndex', rule.get('index', -1))
            if not rules_metadata or not 0 <= rule_index < len(rules_metadata):
                raise ValueError('Cannot resolve SARIF result rule index')
            descriptor = rules_metadata[rule_index]
            rule_id = res.get('ruleId', rule.get('id'))
            if rule_id is not None and descriptor['id'] != rule_id:
                raise ValueError('SARIF result rule ID does not match its rule index')
            if descriptor['defaultConfiguration']['level'] == 'error':
                return True
    return False

if __name__ == "__main__":
    if codeql_sarif_contain_error(sys.argv[1]):
        sys.exit(1)
