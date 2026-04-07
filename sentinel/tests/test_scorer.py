from sentinel.scorer import calculate_score, classify_score


def test_calculate_score_clamps_to_valid_range():
    assert calculate_score([{"score_impact": -150}]) == 0
    assert calculate_score([{"score_impact": 5}]) == 100


def test_classify_score_uses_expected_boundaries():
    assert classify_score(90) == "Strong"
    assert classify_score(75) == "Good"
    assert classify_score(50) == "Needs Attention"
    assert classify_score(49) == "High Risk"
