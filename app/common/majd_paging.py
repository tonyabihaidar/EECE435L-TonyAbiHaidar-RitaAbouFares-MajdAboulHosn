"""Database-side pagination for Majd Aboul Hosn's list endpoints (Sprint 2 optimization).

service_runtime.paginate() receives every matching record as a Python object and
slices out one page. Profiling showed that this dominates Services 7 and 8:
a page of 100 from 20,000 rows converted all 20,000. These helpers keep the exact
request validation and response format of paginate(), but let the repository
run COUNT(*) plus LIMIT/OFFSET, so only the requested page is read and converted.
"""
import math
from urllib.parse import urlencode

from flask import request

from app.common.errors import ApiError


def page_params():
    """Validate ?page= and ?page_size= exactly as service_runtime.paginate() does."""
    def number(name, default, maximum):
        value = request.args.get(name, str(default))
        if len(value) > len(str(maximum)) or not value.isascii() or not value.isdecimal() or not 1 <= int(value) <= maximum:
            raise ApiError(400, f'{name} must be an integer between 1 and {maximum}')
        return int(value)
    return number('page', 1, 1_000_000), number('page_size', 100, 500)


def page_response(items, total, page, size):
    """The same body as service_runtime.paginate(): items, pagination and next link."""
    next_url = None
    if page * size < total:
        args = request.args.to_dict()
        args.update(page=page + 1, page_size=size)
        next_url = request.path + '?' + urlencode(args)
    return {'items': items,
            'pagination': {'page': page, 'page_size': size, 'total': total, 'pages': math.ceil(total / size)},
            'next': next_url}


def where_clause(filters):
    """'col1=? AND col2=?' (or '1=1') and its parameters; column names come from a fixed allow-list."""
    return (' AND '.join(key + '=?' for key in filters) or '1=1'), tuple(filters.values())
