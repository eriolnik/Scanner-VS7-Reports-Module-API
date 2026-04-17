from __future__ import annotations

import abc
import base64
import json
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from http.cookiejar import CookieJar

from scanner_api_models import (
    AssetSnapshot,
    AuditFinding,
    PortRecord,
    ProjectInfo,
    SoftwareRecord,
    TaskInfo,
    TaskLaunchInfo,
    VulnerabilityRecord,
)


class ScannerApiError(RuntimeError):
    pass


class ScannerApiConnectionError(ScannerApiError):
    pass


class ScannerApiAuthError(ScannerApiError):
    pass


class AuthProvider(abc.ABC):
    def prepare(self, client: "ScannerApiClient") -> None:
        return None

    @abc.abstractmethod
    def apply(self, headers: dict[str, str]) -> None:
        raise NotImplementedError


class SessionAuthProvider(AuthProvider):
    def __init__(self, username: str, password: str) -> None:
        self.username = username
        self.password = password

    def prepare(self, client: "ScannerApiClient") -> None:
        login_url = urllib.parse.urljoin(client.login_base_url + "/", "login")
        payload_variants = (
            {"Login": self.username, "Password": self.password},
            {"login": self.username, "password": self.password},
        )

        last_error: Exception | None = None
        for payload in payload_variants:
            try:
                response = client._request_absolute_json(
                    "POST",
                    login_url,
                    body=payload,
                    headers={"Content-Type": "application/json", "Accept": "application/json"},
                )
                code = _safe_text(response.get("code")).upper()
                if code and code not in {"SUCCESS", "OK"}:
                    raise ScannerApiAuthError(f"Ошибка логина Scanner-VS: {code}")
                return
            except Exception as exc:
                last_error = exc

        if last_error is None:
            raise ScannerApiAuthError("Не удалось пройти session login в Scanner-VS.")
        if isinstance(last_error, ScannerApiError):
            raise last_error
        raise ScannerApiAuthError(f"Не удалось пройти session login в Scanner-VS: {last_error}") from last_error

    def apply(self, headers: dict[str, str]) -> None:
        return None


class BasicAuthProvider(AuthProvider):
    def __init__(self, username: str, password: str) -> None:
        self.username = username
        self.password = password

    def apply(self, headers: dict[str, str]) -> None:
        raw = f"{self.username}:{self.password}".encode("utf-8")
        headers["Authorization"] = "Basic " + base64.b64encode(raw).decode("ascii")


class TokenAuthProvider(AuthProvider):
    def __init__(self, token: str, scheme: str = "Bearer") -> None:
        self.token = token
        self.scheme = scheme

    def apply(self, headers: dict[str, str]) -> None:
        headers["Authorization"] = f"{self.scheme} {self.token}"


@dataclass(slots=True)
class ScannerApiConnectionSettings:
    base_url: str
    auth_mode: str
    username: str = ""
    password: str = ""
    token: str = ""
    verify_tls: bool = True
    timeout: int = 30

    @property
    def display_username(self) -> str:
        return self.username.strip()


def normalize_api_base_url(raw_url: str) -> str:
    value = (raw_url or "").strip()
    if not value:
        raise ValueError("Нужно указать URL или IP Scanner-VS.")

    if "://" not in value:
        value = f"https://{value}"

    parsed = urllib.parse.urlparse(value)
    if not parsed.scheme or not parsed.netloc:
        raise ValueError("Не удалось распознать адрес Scanner-VS.")

    path = (parsed.path or "").rstrip("/")
    if not path.endswith("/api/v1"):
        if path.endswith("/api"):
            path = f"{path}/v1"
        elif path:
            path = f"{path}/api/v1"
        else:
            path = "/api/v1"

    return urllib.parse.urlunparse(
        (
            parsed.scheme,
            parsed.netloc,
            path,
            "",
            "",
            "",
        )
    )


def build_auth_provider(settings: ScannerApiConnectionSettings) -> AuthProvider:
    mode = (settings.auth_mode or "").strip().lower()
    if mode == "token":
        token = settings.token.strip()
        if not token:
            raise ValueError("Для token auth нужно указать токен.")
        return TokenAuthProvider(token)
    if mode == "basic":
        username = settings.username.strip()
        if not username or not settings.password:
            raise ValueError("Для basic auth нужны логин и пароль.")
        return SessionAuthProvider(username, settings.password)
    raise ValueError(f"Неподдерживаемый режим авторизации: {settings.auth_mode}")


def _safe_int(value: object) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _safe_text(value: object) -> str:
    return "" if value is None else str(value)


def _first_non_empty(*values: object) -> str:
    for value in values:
        text = _safe_text(value).strip()
        if text:
            return text
    return ""


class ScannerApiClient:
    def __init__(
        self,
        settings: ScannerApiConnectionSettings,
        auth_provider: AuthProvider,
    ) -> None:
        self.settings = settings
        self.base_url = normalize_api_base_url(settings.base_url)
        parsed_base = urllib.parse.urlsplit(self.base_url)
        self.login_base_url = urllib.parse.urlunsplit(
            (parsed_base.scheme, parsed_base.netloc, "", "", "")
        )
        self.auth_provider = auth_provider
        self.cookie_jar = CookieJar()

        handlers: list[urllib.request.BaseHandler] = [
            urllib.request.HTTPCookieProcessor(self.cookie_jar),
        ]
        if self.base_url.startswith("https://"):
            if settings.verify_tls:
                context = ssl.create_default_context()
            else:
                context = ssl._create_unverified_context()
            handlers.append(urllib.request.HTTPSHandler(context=context))

        self.opener = urllib.request.build_opener(*handlers)
        self.auth_provider.prepare(self)

    def request_json(
        self,
        method: str,
        path: str,
        *,
        query: dict[str, object] | None = None,
        body: dict[str, object] | None = None,
    ) -> dict[str, object]:
        url = f"{self.base_url}{path}"
        if query:
            query_pairs = [(key, str(value)) for key, value in query.items() if value is not None]
            if query_pairs:
                url = f"{url}?{urllib.parse.urlencode(query_pairs)}"

        headers = {
            "Accept": "application/json",
        }
        payload: bytes | None = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        self.auth_provider.apply(headers)

        request = urllib.request.Request(
            url,
            data=payload,
            headers=headers,
            method=method.upper(),
        )

        return self._request(request)

    def _request_absolute_json(
        self,
        method: str,
        absolute_url: str,
        *,
        body: dict[str, object] | None = None,
        headers: dict[str, str] | None = None,
    ) -> dict[str, object]:
        payload: bytes | None = None
        merged_headers = dict(headers or {})
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            merged_headers.setdefault("Content-Type", "application/json")
        request = urllib.request.Request(
            absolute_url,
            data=payload,
            headers=merged_headers,
            method=method.upper(),
        )
        return self._request(request)

    def _request(self, request: urllib.request.Request) -> dict[str, object]:
        try:
            with self.opener.open(request, timeout=self.settings.timeout) as response:
                raw = response.read()
        except urllib.error.HTTPError as exc:
            message = self._read_error_message(exc)
            if exc.code in (401, 403):
                raise ScannerApiAuthError(message) from exc
            raise ScannerApiError(message) from exc
        except urllib.error.URLError as exc:
            reason = getattr(exc, "reason", exc)
            raise ScannerApiConnectionError(f"Не удалось подключиться к Scanner-VS: {reason}") from exc
        except ssl.SSLError as exc:
            raise ScannerApiConnectionError(f"Ошибка TLS/SSL: {exc}") from exc

        if not raw:
            return {}
        try:
            return json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError as exc:
            raise ScannerApiError("Scanner-VS вернул неожиданный не-JSON ответ.") from exc

    def _read_error_message(self, exc: urllib.error.HTTPError) -> str:
        try:
            payload = exc.read().decode("utf-8")
        except Exception:
            payload = ""
        if payload:
            try:
                data = json.loads(payload)
                if isinstance(data, dict):
                    return _first_non_empty(
                        data.get("message"),
                        data.get("error"),
                        data.get("details"),
                    ) or f"Ошибка API: HTTP {exc.code}"
            except json.JSONDecodeError:
                return f"Ошибка API: HTTP {exc.code} - {payload}"
        return f"Ошибка API: HTTP {exc.code}"

    def _empty_filter(self) -> dict[str, object]:
        return {"predicates": []}

    def _paginate(
        self,
        path: str,
        item_key: str | tuple[str, ...] | list[str],
        *,
        method: str = "PUT",
        body: dict[str, object] | None = None,
        use_default_filter: bool = True,
        limit: int = 100,
        extra_query: dict[str, object] | None = None,
        max_pages: int = 50,
        sort_by: str = "",
        order_by: str = "asc",
    ) -> list[dict[str, object]]:
        items: list[dict[str, object]] = []
        page = 1
        while page <= max_pages:
            query: dict[str, object] = {"limit": limit, "page": page}
            if extra_query:
                query.update(extra_query)

            def add_sort_fields(target_query: dict[str, object], include_sort: bool) -> dict[str, object]:
                final_query = dict(target_query)
                if include_sort and sort_by:
                    if "sortBy" in final_query or "orderBy" in final_query:
                        pass
                    elif path.startswith("/tasks") or path.startswith("/projects"):
                        final_query["sortBy"] = sort_by
                        final_query["orderBy"] = order_by
                    else:
                        final_query["sort"] = sort_by
                        final_query["order"] = order_by
                return final_query

            request_body = body if body is not None else (self._empty_filter() if use_default_filter else None)
            try:
                response = self.request_json(
                    method,
                    path,
                    query=add_sort_fields(query, include_sort=True),
                    body=request_body,
                )
            except ScannerApiError as exc:
                error_text = str(exc).lower()
                if sort_by and "unavailable sort field name" in error_text:
                    response = self.request_json(
                        method,
                        path,
                        query=add_sort_fields(query, include_sort=False),
                        body=request_body,
                    )
                else:
                    raise
            page_items: object = []
            if isinstance(item_key, (tuple, list)):
                for key in item_key:
                    candidate = response.get(key)
                    if isinstance(candidate, list):
                        page_items = candidate
                        break
            else:
                page_items = response.get(item_key) or []
            if not isinstance(page_items, list):
                break
            items.extend(item for item in page_items if isinstance(item, dict))

            total = _safe_int(response.get("total"))
            if not page_items or (total and len(items) >= total):
                break
            page += 1

        return items

    def get_current_project(self) -> ProjectInfo | None:
        data = self.request_json("GET", "/projects:current")
        project = data.get("project")
        if not isinstance(project, dict):
            return None
        return self._project_from_raw(project)

    def list_projects(self, limit: int = 200) -> list[ProjectInfo]:
        items = self._paginate(
            "/projects",
            "projects",
            limit=limit,
            sort_by="name",
            order_by="asc",
        )
        return [self._project_from_raw(item) for item in items]

    def set_current_project(self, project_id: int) -> None:
        self.request_json("PUT", f"/projects/{project_id}:current")

    def list_tasks(self, limit: int = 100) -> list[TaskInfo]:
        items = self._paginate(
            "/tasks",
            "tasks",
            limit=limit,
            sort_by="name",
            order_by="asc",
        )
        return [self._task_from_raw(item) for item in items]

    def get_task(self, task_id: int) -> TaskInfo:
        data = self.request_json("GET", f"/tasks/{task_id}")
        task = data.get("task")
        if not isinstance(task, dict):
            raise ScannerApiError("API не вернул информацию о задаче.")
        return self._task_from_raw(task)

    def list_task_launches(self, task_id: int, limit: int = 30) -> list[TaskLaunchInfo]:
        items = self._paginate(
            f"/tasks/{task_id}/launches",
            "launches",
            limit=limit,
            sort_by="finishedAt",
            order_by="desc",
        )
        return [self._launch_from_raw(item) for item in items]

    def list_assets_raw(self, limit: int = 100) -> list[dict[str, object]]:
        return self._paginate(
            "/assets",
            "assets",
            limit=limit,
            sort_by="name",
            order_by="asc",
        )

    def get_asset_raw(self, asset_id: int) -> dict[str, object]:
        return self.request_json("GET", f"/asset/{asset_id}")

    def list_asset_ports_raw(self, asset_id: int, limit: int = 200) -> list[dict[str, object]]:
        return self._paginate(
            f"/assets/{asset_id}/ports",
            "ports",
            body=None,
            use_default_filter=False,
            limit=limit,
            extra_query={"order": "asc"},
        )

    def list_asset_software_raw(self, asset_id: int, limit: int = 500) -> list[dict[str, object]]:
        return self._paginate(
            f"/assets/{asset_id}/software",
            "software",
            limit=limit,
            sort_by="name",
            order_by="asc",
        )

    def list_asset_audit_raw(self, asset_id: int, limit: int = 500) -> list[dict[str, object]]:
        return self._paginate(
            f"/assets/{asset_id}/audit",
            "ruleResults",
            limit=limit,
            sort_by="name",
            order_by="asc",
        )

    def list_asset_vulnerable_software_raw(self, asset_id: int, limit: int = 500) -> list[dict[str, object]]:
        return self._paginate(
            f"/assets/{asset_id}/vulnerablesoftware",
            "groups",
            limit=limit,
            sort_by="severity",
            order_by="desc",
        )

    def list_asset_vulnerabilities_raw(
        self,
        asset_id: int,
        soft_id: int,
        limit: int = 500,
    ) -> list[dict[str, object]]:
        return self._paginate(
            f"/assets/{asset_id}/vulnerablesoftware/{soft_id}/vulns",
            "vulnerabilities",
            limit=limit,
            sort_by="severity",
            order_by="desc",
            extra_query={"showFalsePositive": "true"},
        )

    def list_task_inventory_raw(
        self,
        task_id: int,
        launch_id: int,
        limit: int = 500,
    ) -> list[dict[str, object]]:
        return self._paginate(
            f"/tasks/{task_id}/inventory",
            "results",
            limit=limit,
            sort_by="ip",
            order_by="asc",
            extra_query={"launchID": launch_id},
        )

    def list_task_vulnerable_software_raw(
        self,
        task_id: int,
        launch_id: int,
        limit: int = 500,
    ) -> list[dict[str, object]]:
        items = self._paginate(
            f"/tasks/{task_id}/vulnerable_soft",
            ("affectedSoftware", "groups"),
            limit=limit,
            sort_by="severity",
            order_by="desc",
            extra_query={"launchID": launch_id},
        )
        flattened: list[dict[str, object]] = []
        for item in items:
            softwares = item.get("softwares")
            if isinstance(softwares, list):
                flattened.extend(software for software in softwares if isinstance(software, dict))
            else:
                flattened.append(item)
        return flattened

    def list_task_vulnerabilities_raw(
        self,
        task_id: int,
        software_id: int,
        launch_id: int,
        limit: int = 500,
    ) -> list[dict[str, object]]:
        return self._paginate(
            f"/tasks/{task_id}/vulnerable_soft/{software_id}/vulns",
            "vulnerabilities",
            limit=limit,
            sort_by="vulnID",
            order_by="asc",
            extra_query={"launchID": launch_id},
        )

    def fetch_current_asset_snapshots(self) -> list[AssetSnapshot]:
        snapshots: list[AssetSnapshot] = []
        for asset_raw in self.list_assets_raw():
            asset_id = _safe_int(asset_raw.get("id"))
            if not asset_id:
                asset_info = asset_raw.get("assetInfo") or {}
                if isinstance(asset_info, dict):
                    asset_id = _safe_int(asset_info.get("id"))
            if not asset_id:
                continue

            details = self.get_asset_raw(asset_id)
            snapshot = self._asset_snapshot_from_raw(asset_raw, details)
            try:
                snapshot.ports = sorted(
                    [self._port_from_raw(item) for item in self.list_asset_ports_raw(asset_id)],
                    key=lambda item: (item.number is None, item.number or 0, item.protocol.lower(), item.service.lower()),
                )
            except ScannerApiError:
                snapshot.ports = []

            try:
                snapshot.software = [self._software_from_raw(item) for item in self.list_asset_software_raw(asset_id)]
            except ScannerApiError:
                snapshot.software = []

            for group in self.list_asset_vulnerable_software_raw(asset_id):
                softwares = group.get("softwares") or []
                if not isinstance(softwares, list):
                    continue
                for software in softwares:
                    if not isinstance(software, dict):
                        continue
                    soft_id = _safe_int(software.get("id"))
                    if not soft_id:
                        continue
                    vuln_rows = self.list_asset_vulnerabilities_raw(asset_id, soft_id)
                    for vuln_raw in vuln_rows:
                        if not isinstance(vuln_raw, dict):
                            continue
                        snapshot.vulnerabilities.append(
                            self._asset_vulnerability_from_raw(asset_id, software, vuln_raw)
                        )

            try:
                snapshot.audit_findings = [
                    self._audit_finding_from_raw(item)
                    for item in self.list_asset_audit_raw(asset_id)
                    if isinstance(item, dict)
                ]
            except ScannerApiError:
                snapshot.audit_findings = []
            snapshots.append(snapshot)

        return snapshots

    def fetch_task_launch_snapshots(self, task_id: int, launch_id: int) -> list[AssetSnapshot]:
        inventory_lookup = {
            _safe_int(item.get("assetId")): item
            for item in self.list_task_inventory_raw(task_id, launch_id)
            if isinstance(item, dict)
        }

        snapshots_by_asset: dict[int, AssetSnapshot] = {}
        softwares = self.list_task_vulnerable_software_raw(task_id, launch_id)
        for software in softwares:
            if not isinstance(software, dict):
                continue
            asset_id = _safe_int(software.get("assetID"))
            if not asset_id:
                continue

            snapshot = snapshots_by_asset.get(asset_id)
            if snapshot is None:
                snapshot = self._task_asset_snapshot_from_raw(asset_id, software, inventory_lookup.get(asset_id))
                snapshots_by_asset[asset_id] = snapshot

            software_id = _safe_int(software.get("id"))
            if not software_id:
                continue

            for vuln_raw in self.list_task_vulnerabilities_raw(task_id, software_id, launch_id):
                if not isinstance(vuln_raw, dict):
                    continue
                snapshot.vulnerabilities.append(
                    self._task_vulnerability_from_raw(asset_id, software, vuln_raw)
                )

        return sorted(snapshots_by_asset.values(), key=lambda item: (item.asset_name.lower(), item.asset_id))

    def _project_from_raw(self, raw: dict[str, object]) -> ProjectInfo:
        return ProjectInfo(
            project_id=_safe_int(raw.get("id")),
            name=_safe_text(raw.get("name")),
            description=_safe_text(raw.get("description")),
            host_count=_safe_int(raw.get("hostCount")),
            vulns_count=_safe_int(raw.get("vulnsCount")),
            passwords_count=_safe_int(raw.get("passwordsCount")),
            reports_count=_safe_int(raw.get("reportsCount")),
            updated_at=_safe_text(raw.get("updatedAt")),
        )

    def _task_from_raw(self, raw: dict[str, object]) -> TaskInfo:
        return TaskInfo(
            task_id=_safe_int(raw.get("id")),
            name=_safe_text(raw.get("name")),
            task_type=_safe_text(raw.get("type")),
            state=_safe_text(raw.get("state")),
            created_at=_safe_text(raw.get("createdAt")),
            updated_at=_safe_text(raw.get("updatedAt")),
        )

    def _launch_from_raw(self, raw: dict[str, object]) -> TaskLaunchInfo:
        return TaskLaunchInfo(
            launch_id=_safe_int(raw.get("id")),
            state=_safe_text(raw.get("state")),
            created_at=_safe_text(raw.get("createdAt")),
            finished_at=_safe_text(raw.get("finishedAt")),
            updated_at=_safe_text(raw.get("updatedAt")),
        )

    def _asset_snapshot_from_raw(
        self,
        asset_raw: dict[str, object],
        details_raw: dict[str, object],
    ) -> AssetSnapshot:
        asset_info = asset_raw.get("assetInfo") or {}
        if not isinstance(asset_info, dict):
            asset_info = {}
        details_asset_info = details_raw.get("assetInfo") or {}
        if not isinstance(details_asset_info, dict):
            details_asset_info = {}
        network = details_raw.get("network") or {}
        if not isinstance(network, dict):
            network = {}
        os_info = details_raw.get("os") or {}
        if not isinstance(os_info, dict):
            os_info = {}
        device = details_raw.get("device") or asset_raw.get("device") or {}
        if not isinstance(device, dict):
            device = {}

        asset_id = _safe_int(asset_raw.get("id")) or _safe_int(asset_info.get("id")) or _safe_int(details_asset_info.get("id"))
        return AssetSnapshot(
            asset_id=asset_id,
            asset_name=_first_non_empty(details_asset_info.get("name"), asset_info.get("name")),
            ip=_first_non_empty(network.get("ipv4"), network.get("ipv6")),
            hostname=_safe_text(network.get("hostname")),
            fqdn=_safe_text(network.get("fqdn")),
            os_name=_first_non_empty(os_info.get("prettyName"), os_info.get("name")),
            os_vendor=_safe_text(os_info.get("vendor")),
            os_version=_first_non_empty(os_info.get("version"), os_info.get("versionId")),
            device_text=_first_non_empty(device.get("text"), device.get("type")),
        )

    def _task_asset_snapshot_from_raw(
        self,
        asset_id: int,
        software_raw: dict[str, object],
        inventory_raw: dict[str, object] | None,
    ) -> AssetSnapshot:
        inventory_raw = inventory_raw or {}
        return AssetSnapshot(
            asset_id=asset_id,
            asset_name=_first_non_empty(
                inventory_raw.get("assetName"),
                software_raw.get("groupName"),
                software_raw.get("fqdn"),
                software_raw.get("ip"),
            ),
            ip=_first_non_empty(inventory_raw.get("assetIp"), software_raw.get("ip")),
            hostname=_safe_text(inventory_raw.get("assetHostname")),
            fqdn=_safe_text(software_raw.get("fqdn")),
        )

    def _port_from_raw(self, raw: dict[str, object]) -> PortRecord:
        state = raw.get("state") or {}
        if not isinstance(state, dict):
            state = {}
        return PortRecord(
            number=_safe_int(raw.get("number")) or None,
            protocol=_safe_text(raw.get("protocol")),
            state=_first_non_empty(state.get("name"), state.get("description")),
            service=_safe_text(raw.get("service")),
            product=_safe_text(raw.get("product")),
            version=_safe_text(raw.get("version")),
        )

    def _software_from_raw(self, raw: dict[str, object]) -> SoftwareRecord:
        return SoftwareRecord(
            software_id=_safe_int(raw.get("id")) or None,
            name=_safe_text(raw.get("name")),
            vendor=_safe_text(raw.get("vendor")),
            version=_safe_text(raw.get("version")),
            architecture=_safe_text(raw.get("architecture")),
            port=_safe_int(raw.get("port")) or None,
            connection_id=_safe_int(raw.get("connectionID")) or None,
            connection_name=_safe_text(raw.get("connectionName")),
            software_type=_safe_text(raw.get("type")),
        )

    def _audit_finding_from_raw(self, raw: dict[str, object]) -> AuditFinding:
        failure_messages = raw.get("failureMessages") or []
        if not isinstance(failure_messages, list):
            failure_messages = []
        return AuditFinding(
            name=_safe_text(raw.get("name")),
            group=_safe_text(raw.get("group")),
            result=_safe_text(raw.get("result")),
            description=_safe_text(raw.get("description")),
            failure_messages=[_safe_text(item) for item in failure_messages],
            asset_id=_safe_int(raw.get("assetID")) or None,
            connection_id=_safe_int(raw.get("connectionID")) or None,
        )

    def _asset_vulnerability_from_raw(
        self,
        asset_id: int,
        software_raw: dict[str, object],
        vuln_raw: dict[str, object],
    ) -> VulnerabilityRecord:
        vuln_info = vuln_raw.get("vuln_info") or {}
        if not isinstance(vuln_info, dict):
            vuln_info = {}
        related_ids = vuln_info.get("relatedIDs") or []
        if not isinstance(related_ids, list):
            related_ids = []
        related_packages = [
            _first_non_empty(
                software_raw.get("name"),
                software_raw.get("vendor"),
                software_raw.get("version"),
            ).strip()
        ]
        return VulnerabilityRecord(
            vuln_id=_first_non_empty(vuln_info.get("vulnID"), vuln_info.get("name")),
            name=_safe_text(vuln_info.get("name")),
            severity=_safe_text(vuln_info.get("severity")),
            vuln_type=_safe_text(vuln_info.get("type")),
            description=_safe_text(vuln_info.get("description")),
            detected_at=_safe_text(software_raw.get("detectedAt")),
            cvss2=_safe_text(vuln_info.get("cvss2")),
            cvss3=_safe_text(vuln_info.get("cvss3")),
            cvss4=_safe_text(vuln_info.get("cvss4")),
            epss=_safe_text(vuln_info.get("epss")),
            percentile=_safe_text(vuln_info.get("percentile")),
            is_kev=bool(vuln_info.get("isKev")),
            is_false_positive=bool(vuln_raw.get("isFalsePositive")),
            related_ids=[_safe_text(item) for item in related_ids],
            related_packages=[item for item in related_packages if item],
            software_name=_safe_text(software_raw.get("name")),
            software_vendor=_safe_text(software_raw.get("vendor")),
            software_version=_safe_text(software_raw.get("version")),
            asset_id=asset_id,
        )

    def _task_vulnerability_from_raw(
        self,
        asset_id: int,
        software_raw: dict[str, object],
        vuln_raw: dict[str, object],
    ) -> VulnerabilityRecord:
        related_ids = vuln_raw.get("relatedIDs") or []
        if not isinstance(related_ids, list):
            related_ids = []
        related_packages = [
            _first_non_empty(
                software_raw.get("name"),
                software_raw.get("vendor"),
                software_raw.get("version"),
            ).strip()
        ]
        return VulnerabilityRecord(
            vuln_id=_first_non_empty(vuln_raw.get("vulnID"), vuln_raw.get("name")),
            name=_safe_text(vuln_raw.get("name")),
            severity=_safe_text(vuln_raw.get("severity")),
            vuln_type=_safe_text(vuln_raw.get("type")),
            description="",
            detected_at=_safe_text(software_raw.get("detectedAt")),
            cvss2=_safe_text(vuln_raw.get("cvssv2Score")),
            cvss3=_safe_text(vuln_raw.get("cvssv3Score")),
            cvss4=_safe_text(vuln_raw.get("cvssv4Score")),
            epss=_safe_text(vuln_raw.get("epss")),
            percentile=_safe_text(vuln_raw.get("percentile")),
            is_kev=bool(vuln_raw.get("isKev")),
            related_ids=[_safe_text(item) for item in related_ids],
            related_packages=[item for item in related_packages if item],
            software_name=_safe_text(software_raw.get("name")),
            software_vendor=_safe_text(software_raw.get("vendor")),
            software_version=_safe_text(software_raw.get("version")),
            asset_id=asset_id,
        )


def create_api_client(settings: ScannerApiConnectionSettings) -> ScannerApiClient:
    return ScannerApiClient(settings, build_auth_provider(settings))
