def test_queue_check_ok_and_alerts():
    from verified.monitor import check_queue
    assert check_queue("", query=lambda: (2, 30.0, 0)).ok
    slow = check_queue("", query=lambda: (4, 900.0, 0))
    assert not slow.ok and "15 min" in slow.detail
    dead = check_queue("", query=lambda: (0, 0, 2))
    assert not dead.ok and "2 jobs set aside" in dead.detail


def test_queue_check_reports_a_database_it_cannot_reach():
    from verified.monitor import check_queue
    def boom():
        raise OSError("down")
    r = check_queue("", query=boom)
    assert not r.ok and "could not run" in r.detail


def test_queue_check_is_skipped_without_configuration():
    from verified.monitor import _queue_result
    assert _queue_result({}).ok
