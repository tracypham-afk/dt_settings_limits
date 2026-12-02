# The single-object limits workflow

Dynatrace defines many limits in settings objects used by the [Settings 2.0 framework](https://docs.dynatrace.com/docs/manage/settings-20). There are two kinds of schemas:

- **multiObject schemas** allow many objects per scope. The limit is the schema-level `maxObjects` (objects per scope). This is covered by the `limits_calc_and_ingest` workflows. Refer to https://github.com/Dynatrace/limit-dashboard 
- **non-multiObject (single-object) schemas** allow one object per scope. Their limits sit on **list/set properties inside the object value**, for example `groupLaunchpads` in `app:dynatrace.launcher:home.launchpad`. This is covered by the workflow in this document.

The **[limits_single_object_calc_and_ingest_public](wftpl_limits_single_object_calc_and_ingest_public.yaml)** workflow finds every single-object schema that defines a `maxObjects` limit on a list/set property, measures the longest list currently used per scope, and ingests the result into Dynatrace as business events. You can then query the data with DQL or use the dashboard template.

The same data can be collected ad hoc from the command line with `python dt_settings_limits.py --object-mode single`. The workflow is a port of that logic.

## How the workflow works

| Task | What it does |
|------|--------------|
| `sfm_bookmark` | Dummy task that runs a free query, used for workflow usage monitoring (see below). |
| `get_single_object_schemas` | Lists all schema IDs where `multiObject` is not `true`. |
| `get_limits` | Loops over the schemas (concurrency 5). For each schema it reads the definition, walks the properties (following type references) and collects list/set properties that define `maxObjects`. Schemas with no such limit return nothing. Otherwise it reads all objects of the schema, with pagination and across all scopes, and records the longest list per scope and property. |
| `cleanup` | Flattens the per-schema row arrays and removes empty iterations. |
| `summary` | Exposes the cleaned result of `cleanup`. |
| `ingest` | Posts the rows as business events with `event.type = dynatrace.limits.single_object`. |

Each ingested row has these fields:

| Field | Meaning |
|-------|---------|
| `schemaId` | Settings schema ID. |
| `displayName` | Display name of the schema. |
| `description` | Description of the schema. |
| `scope` | Scope of the settings object, for example `environment`. A schema with no objects gets one row with scope `(no objects)` and `current = 0`. |
| `property` | Path of the limited list/set property, for example `groupLaunchpads` or `rules[].conditions`. |
| `limit` | `maxObjects` defined on that property. |
| `current` | Longest list found in any single object of that scope. |
| `pct` | `current / limit * 100`, rounded to one decimal. |

The event type is `dynatrace.limits.single_object`, so these events do not mix with the `dynatrace.limits` events of the multiObject workflows or break their dashboard.

### Permissions

The workflow reads settings schemas and settings objects with the Dynatrace SDK clients, so the user or service the workflow runs as needs read access to them (`settings.read` / `settings:schemas:read` and `settings:objects:read`). The workflow also ingests business events. Schemas that cannot be read are logged and skipped; the rest of the run continues.

### Known limitations

- `app:*` schemas are read through the classic Settings API, as in the multiObject workflow. The App Settings API fallback that `dt_settings_limits.py` has is not part of the workflow.
- The workflow reads every object of every schema that has a list limit. On environments with many objects it can take a while; the task timeout is 3600 seconds.

## DQL query and dashboard

The **[product_limits_single_object_dashboard](product_limits_single_object_dashboard.json)** file is a dashboard template with a honeycomb overview and a detail table. Upload it in the "Dashboards" app to get an overview without manual setup. The DQL queries and dashboard settings are already included.

The template has these dashboard variables:

| Variable | Purpose |
|----------|---------|
| `LevelThreshold` | Only show rows at or above this usage percentage (`none`, 0, 20, 50, 70, 90). |
| `Schema`, `DisplayName`, `Property`, `Scope` | Multi-select filters. Each list starts with `*`, which is selected by default and means "all". |

If you prefer a manual setup, this is the basic DQL query you can put on a dashboard or notebook:

```
fetch bizevents
| filter event.type == "dynatrace.limits.single_object"
| filter isNotNull(limit)
| fields timestamp, schemaId, current, limit, level = (current * 1.0/limit) * 100, property, displayName, scope
| dedup schemaId, scope, property, sort: { timestamp desc, level desc }
| sort isNotNull(current), timestamp, level desc
| fieldsRemove timestamp
| fieldsAdd status = if (level < 70, "🟢")
| fieldsAdd status = if (level >= 70, "🟠", else: status)
| fieldsAdd status = if (level >= 100, "🔴", else: status)
```

Status indicators:

- 🟢 usage below 70%
- 🟠 usage from 70% up to 100%
- 🔴 usage at or above 100%

The query returns every event ingested in the selected timeframe. If the workflow runs regularly, add `| dedup schemaId, scope, property, sort: { timestamp desc }` after the `isNotNull(limit)` filter to keep only the latest value per schema, scope and property. The dashboard template does this.

## Dashboard settings for better readability

If you set up the dashboard manually, you can improve the table in the tile settings under the "Visual" tab:

1. In "Columns", turn on "Line wrap" with "Custom" and select the `displayName`, `description` and `property` columns.
2. In "Units and formats", add `level` and choose "Percent" as the unit.
3. Add thresholds on `level`: green from 0, orange from 70 and red from 100.

These settings are already included in the dashboard template.

## Workflow usage monitoring

To monitor workflow execution, the dummy task `sfm_bookmark` runs this free query:

```
data record(dt_limits_single_object_workflow = 1)
```

Note that the marker is `dt_limits_single_object_workflow`, not the `dt_limits_workfow` marker of the multiObject workflows, so the two workflows can be told apart in self-monitoring.
