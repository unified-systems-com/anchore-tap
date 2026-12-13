"""`manage.py anchore_field_check`: what an Anchore pull left on the grid, safe to paste into an issue.

    manage.py anchore_field_check --as <username>

Runs as the named user, who must hold ``grid.read``; reads only, writes nothing; prints Markdown with counts and
shapes and no value (req-anchore-field-check). See ``tap_plugin.anchore.field_check``.
"""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version
from typing import Any

from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError, CommandParser

from tap_auth.actors import acting_as


def _package_version() -> str:
    try:
        return version("anchore-tap")
    except PackageNotFoundError:
        return "unknown"


class Command(BaseCommand):
    help = "Report what Anchore pulls left on the grid, as counts and shapes with no values, for a GitHub issue (req-anchore-field-check)."

    def add_arguments(self, parser: CommandParser) -> None:
        parser.add_argument("--as", dest="operator", required=True, help="Username to read as; must hold grid.read.")

    def handle(self, *args: Any, **options: Any) -> None:
        from tap_plugin.anchore import field_check as check

        from tap_auth.errors import AuthzError
        from tap_auth.policy import authorize
        from tap_grid.caller_context import get_caller_context

        try:
            operator = get_user_model().objects.get(username=options["operator"])
        except get_user_model().DoesNotExist as exc:
            raise CommandError(f"no user {options['operator']!r}") from exc
        try:
            with acting_as(operator):
                authorize(get_caller_context(), "grid.read", operation="anchore.field_check")
                facts = check.gather()
        except AuthzError as exc:
            raise CommandError(f"refused: {exc}") from exc
        try:
            text = check.report(facts, _package_version())
        except check.Leak as exc:
            raise CommandError(f"refused: {exc}") from exc
        self.stdout.write(text, ending="")
