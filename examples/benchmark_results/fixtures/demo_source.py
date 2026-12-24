"""Original controlled demo: no imports or side effects."""
def classify(value: int) -> str:
    return "positive" if value > 0 else "nonpositive"

RESULT = [classify(x) for x in [-2, 0, 3]]
