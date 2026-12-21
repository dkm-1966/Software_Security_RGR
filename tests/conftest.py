import os
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))


@pytest.fixture()
def client():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    os.environ["MEDBOOK_DB"] = path
    # імпорт після встановлення шляху до БД
    import importlib
    from app import db as dbmod
    importlib.reload(dbmod)
    import app.main as mainmod
    importlib.reload(mainmod)
    app = mainmod.create_app()
    app.config.update(TESTING=True)
    with app.test_client() as c:
        yield c
    try:
        os.remove(path)
    except OSError:
        pass


def login(client, username, password):
    return client.post("/login", data={"username": username, "password": password},
                       follow_redirects=False)
