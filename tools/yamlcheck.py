#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The pqmesh Authors
#
# Parse YAML files strictly: duplicate keys are errors (GitHub rejects a
# workflow with one; most YAML libraries keep the last silently).
# Usage: tools/yamlcheck.py FILE...
import sys, yaml
class Strict(yaml.SafeLoader): pass
def no_dups(loader, node, deep=False):
    keys = [loader.construct_object(k, deep=deep) for k, _ in node.value]
    d = [k for k in set(keys) if keys.count(k) > 1]
    if d: raise yaml.constructor.ConstructorError(None, None, f"duplicate key(s) {d}", node.start_mark)
    return yaml.SafeLoader.construct_mapping(loader, node, deep)
Strict.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, no_dups)
bad = 0
for f in sys.argv[1:]:
    try: list(yaml.load_all(open(f), Loader=Strict))
    except Exception as e: print(f, e); bad = 1
sys.exit(bad)
