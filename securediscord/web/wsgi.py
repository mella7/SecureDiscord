"""gunicorn entry point:  gunicorn securediscord.web.wsgi:app"""

from . import create_app

app = create_app()
