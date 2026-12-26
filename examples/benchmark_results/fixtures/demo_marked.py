# AegisMark:v1:mRiZGJkYKk4qTipOWhJaEloSySTJJMkkq3-rf6t_WiNaI1ojIV0hXSFd_iv-K_4rldSV1JXU1AjUCNQIL_Iv8i_yphamFqYWBakFqQWpBi4GLgYulL2UvZS9NBU0FTQVk4aThpOGETQRNBE0NbM1szWz1UvVS9VL8oLygvKC
"Original controlled demo: no imports or side effects."
def classify(value: int) -> str:
    return 'positive' if value > 0 else 'nonpositive'

RESULT = [classify(x) for x in [-2, 0, 3]]
