from pathlib import Path

from streamlit.testing.v1 import AppTest

APP = Path(__file__).resolve().parents[2] / "streamlit_app" / "app.py"


def test_standalone_lab_and_language():
    lab = AppTest.from_file(str(APP)).run()
    assert not lab.exception
    assert "Scientific Lab" in lab.title[0].value
    lab.sidebar.radio[0].set_value("English").run()
    lab.sidebar.radio[1].set_value("Evaluator and propositions").run()
    assert not lab.exception
    assert lab.metric[0].value == "40"
    lab.checkbox[0].set_value(True).run()
    assert lab.metric[0].value == "25 – 50"
    lab.sidebar.radio[1].set_value("Experiments").run()
    lab.selectbox[0].set_value("oracle").run()
    lab.button[0].click().run()
    assert not lab.exception
    assert "agreements" in lab.dataframe[0].value.columns
