# Dynatrace settings limits report

`dt_settings_limits.py` lists the limits defined in Dynatrace Settings 2.0 schemas and compares them with the current usage in your tenant, for example the Launchpad group limit or the anomaly detection limits.

It checks two kinds of limit for every schema:

1. **Objects per scope.** The schema-level `maxObjects`, for multiObject schemas only.
2. **List and set properties.** A `maxObjects` on a collection inside an object's value, for example `groupLaunchpads` in `app:dynatrace.launcher:home.launchpad`. Usage is the longest list found in any single object of that scope.

## Requirements

- Python 3.10 or newer
- Packages from `requirements.txt` (`requests`, `python-dotenv`)

```bash
pip install -r requirements.txt
```

## Configuration

Set the values in a `.env` file next to the script. The script loads it with `load_dotenv(override=True)`, so values in the `.env` file always win over variables with the same name that are already set in your shell or system. This stops a stale `DT_ENV_URL` or token set elsewhere from being used by mistake. A variable that is not in the `.env` file is still read from the environment.

```
DT_ENV_URL=https://<env-id>.live.dynatrace.com
```

`DT_ENV_URL` is always required. For Managed or an ActiveGate use `https://<activegate>:9999/e/<env-id>`.

### Authentication

`--auth auto` (the default) uses the first method that is configured, in this order: API token, platform token, browser login. If `DT_API_TOKEN` is set in your `.env`, it is used even when other settings are present. Pass `--auth browser` or `--auth platform-token` to choose a different method.

| Method | `--auth` | Settings | Scopes |
|---|---|---|---|
| API token | `token` | `DT_API_TOKEN` | `settings.read` |
| Platform token | `platform-token` | `DT_PLATFORM_TOKEN` | `settings:schemas:read`, `settings:objects:read`, `app-settings:objects:read` |
| Browser login (OAuth) | `browser` | `DT_OAUTH_CLIENT_ID` | same as the platform token |

#### API token

The simplest option. Create an API token with the `settings.read` scope and add it to your `.env` file:

```
DT_ENV_URL=https://<env-id>.live.dynatrace.com
DT_API_TOKEN=dt0c01...
```

An API token uses the classic Settings API for every schema, including `app:` schemas such as the Launchpad one. It doesn't need the App Settings API or the `Dt-App-Context` header.

#### Browser login

The script opens the Dynatrace login page in your browser, and the scan starts after you log in successfully.

One-time setup: create an OAuth client with grant type **Authorization code**. Register the redirect URI `http://localhost:5344/auth/login`, and give the client the scopes in the table above.

```
DT_ENV_URL=https://<env-id>.live.dynatrace.com
DT_OAUTH_CLIENT_ID=dt0s...
```

Optional settings:

| Variable | Default | Purpose |
|---|---|---|
| `DT_OAUTH_CLIENT_SECRET` | none | Only if the client has a secret |
| `DT_OAUTH_REDIRECT_PORT` | `5344` | Local port for the login redirect. The registered redirect URI must use the same port |
| `DT_OAUTH_SCOPES` | `settings:schemas:read settings:objects:read app-settings:objects:read` | Scopes to request |
| `DT_PLATFORM_URL` | derived from `DT_ENV_URL` | For example `https://<env-id>.apps.dynatrace.com` |
| `DT_SSO_URL` | derived from `DT_ENV_URL` | For example `https://sso.dynatrace.com` |
| `DT_APP_SETTINGS_PATH` | `/platform/app-settings/v2` | Path of the App Settings API |
| `DT_APP_CONTEXT` | app ID from the schema ID | Value of the `Dt-App-Context` header the App Settings API requires, for example `dynatrace.launcher` for `app:dynatrace.launcher:home.launchpad` |

Tokens are kept in memory only, so every run asks you to log in again. Access tokens last about 10 minutes. The script renews them automatically when a refresh token is issued.

If the script can't derive the platform URL from `DT_ENV_URL`, for example with an ActiveGate URL, it asks you to set `DT_PLATFORM_URL`.

## Usage

```bash
python dt_settings_limits.py [options]
```

### Options

| Option | Description |
|---|---|
| `--schema-id ID` | Scan one schema by exact ID. Repeatable. |
| `--filter TEXT` | Scan schemas whose ID or display name contains the text (case-insensitive). Repeatable. Ignored if `--schema-id` is given. |
| `--object-mode {all,multi,single}` | `multi` = multiObject schemas only, `single` = non-multiObject schemas only, `all` = both (default). |
| `--min-pct N` | Only show rows at or above N% utilization. |
| `--summary` | One row per schema and limit instead of one row per scope. |
| `--threshold N` | Utilization % for the "scopes at or above threshold" column of `--summary` (default 80). |
| `--csv FILE` | Also write the results to a CSV file. Overwrites an existing file. |
| `--auth {auto,token,platform-token,browser}` | Authentication method (default `auto`). |
| `--workers N` | Number of parallel requests (default 5). Lower it if you hit rate limits. |
| `--dump-schema` | Print the raw definition of the selected schema(s) and exit. Useful to see where a limit is defined. |

With no `--schema-id` or `--filter`, the script scans the whole schema list.

### Examples

Scan the whole tenant, logging in through the browser:

```bash
python dt_settings_limits.py --auth browser
```

One schema, for example the Launchpad groups:

```bash
python dt_settings_limits.py --schema-id app:dynatrace.launcher:home.launchpad
```

Several schemas by keyword:

```bash
python dt_settings_limits.py --filter anomaly --filter launch
```

Only the limits that are close to being reached, saved to CSV:

```bash
python dt_settings_limits.py --min-pct 80 --csv limits.csv
```

Only multiObject or only non-multiObject schemas:

```bash
python dt_settings_limits.py --object-mode multi
python dt_settings_limits.py --object-mode single
```

One row per schema, which is much shorter than the per-scope output:

```bash
python dt_settings_limits.py --object-mode single --summary --csv summary.csv
python dt_settings_limits.py --summary --threshold 60 --min-pct 70
```

Show how a schema defines its limits:

```bash
python dt_settings_limits.py --schema-id app:dynatrace.launcher:home.launchpad --dump-schema
```

## Output

### Per scope (default)

| Column | Meaning |
|---|---|
| `schemaId` | Settings schema |
| `scope` | Scope of the objects, for example `environment` or a host. For `app:` schemas it shows the owner, for example `owner:all-users`. |
| `limit` | `(objects per scope)` or the name of the list property, for example `groupLaunchpads` |
| `used` | Objects in that scope, or the longest list in one object |
| `max` | The limit |
| `pct` | `used` divided by `max`, in percent |

The CSV also has `displayName` and `multiObject`. Rows are sorted by `pct`, highest first. A schema with a limit but no objects shows one row with the scope `(no objects)`.

### Summary (`--summary`)

| Column | Meaning |
|---|---|
| `scopes` | Number of scopes that have objects |
| `max` | The limit |
| `max_used` | Highest usage found in any one scope |
| `pct` | That highest utilization |
| `scope_at_max` | The scope where it occurs |
| `scopes_at_or_above_threshold` | Number of scopes at or above `--threshold` |

With `--summary`, `--min-pct` applies to the highest utilization per schema.

### Progress messages

Progress and the final summary go to stderr, for example:

```
Done: 57 of 211 non-multiObject schemas define a limit (342 scanned, 2985 rows).
```

The first number is schemas that define a limit. The second is schemas that match `--object-mode`. The brackets show how many schemas were scanned in total and how many rows were produced.

## What to know

- **Limits apply per scope.** One schema can produce many rows, for example one for every host that has objects. Use `--min-pct` or `--summary` to cut the output down.
- **`app:` schemas** are read through the App Settings API first (scope `app-settings:objects:read`, plus the `Dt-App-Context` header). If that fails, the script falls back to the classic Settings API, which needs `settings:objects:read`. If both fail, the error shows both responses. `builtin:` schemas always use the classic Settings API and need `settings:objects:read`.
- **Missing scopes.** If your token lacks the scope needed to read a group of schemas, the script skips them and prints one message instead of an error for each schema.
- **Some schemas are not visible** to the Settings API, so they can't appear in the report.
- **Number of API calls.** One run makes about 1 + N + P calls. N is the number of schemas scanned, one definition call each. P is the number of object pages, one per 500 objects for each schema that has a limit. Browser login adds one token call. Filters such as `--schema-id` and `--filter` reduce N. `--object-mode` does not.

## Troubleshooting

| Problem | Likely cause |
|---|---|
| `401` after login | The token expired and could not be refreshed. Run the script again. Also check that `DT_API_TOKEN`, `DT_PLATFORM_TOKEN` or the OAuth client in your `.env` is current. |
| `403` | The token or your user lacks the scope or permission. The error shows the server's response, which usually names the missing scope. |
| `400` from the App Settings API | The script retries with simpler parameters, then falls back to the classic Settings API. A message about the `Dt-App-Context` header means the header value is wrong: set `DT_APP_CONTEXT`. |
| `404` from the App Settings API | Wrong API path. The script tries `/v2` as a fallback. Otherwise set `DT_APP_SETTINGS_PATH`. |
| `429` or slow runs | Rate limiting. The script retries automatically. Lower `--workers`, for example to 2. |
| "No limits found" for a schema | The schema defines no `maxObjects` the script recognises. Run with `--dump-schema` to see its definition. |
| Login page does not open | Copy the URL the script prints into a browser. Make sure the redirect port is free and matches the OAuth client. |