import os

os.environ["DATABASE_URL"] = "sqlite:////tmp/opencode/test_security_agent.db"

import pytest

from security_agent import store


@pytest.fixture(autouse=True)
def reset_store_db():
    store.init_db()
    from sqlalchemy.orm import sessionmaker
    Session = sessionmaker(bind=store.get_engine())
    s = Session()
    for model in (store.Invitation, store.Session, store.ApiKey, store.Account, store.Finding, store.Recommendation, store.Project):
        s.query(model).delete()
    s.commit()
    s.close()
