# AegisMark:v1:mR-ZH5kfKkUqRSpFWhxaHFocyS7JLskuq3ireKt4WiBaIFogIVMhUyFT_iT-JP4kldaV1pXW1B_UH9QfL_gv-C_4phmmGaYZBbMFswWzBjMGMwYzlL2UvZS9NBA0EDQQk5-Tn5OfES4RLhEuNbA1sDWw1UvVS9VL8obyhvKG
"Original controlled demo: no imports or side effects."
def classify(value: int) -> str:
    return 'positive' if value > 0 else 'nonpositive'

RESULT = [classify(x) for x in [-2, 0, 3]]
