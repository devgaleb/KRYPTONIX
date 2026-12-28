# Sigma Laboratory

The bundled `rules/sigma/lab-example.yml` is a rule fixture, not proof of full Sigma compatibility. The existing `/api/v2/rules/test` endpoint tests the built-in EventWeave rules; it does not parse arbitrary Sigma YAML. For full compatibility, install a maintained Sigma backend such as pySigma and implement field mapping, pipeline selection, rule validation, test-event evaluation, and rule provenance. Never silently treat unsupported modifiers or condition syntax as valid. Show parse errors and unsupported features in the UI.
