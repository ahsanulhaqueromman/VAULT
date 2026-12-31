"""Shared request bounds for the standard 10/50/100 row pagers."""
from dataclasses import dataclass

from domain.shared.errors import ValidationError


@dataclass(frozen=True)
class PageRequest:
    page: int
    size: int

    @classmethod
    def optional(cls, params, prefix=""):
        if prefix+"page" not in params and prefix+"size" not in params:
            return None  # Keep unpaged API clients and exports compatible.
        try:
            page = int(params.get(prefix+"page", 1))
            size = int(params.get(prefix+"size", 10))
        except (TypeError, ValueError):
            raise ValidationError("Invalid page or page size")
        if not 1 <= page <= 1_000_000 or size not in (10, 50, 100):
            raise ValidationError("Invalid page or page size")
        return cls(page, size)

    def window(self, total):
        pages = max(1, (total + self.size - 1) // self.size)
        page = min(self.page, pages)
        start = (page - 1) * self.size
        return slice(start, start + self.size), dict(page=page, size=self.size, pages=pages, total=total)
