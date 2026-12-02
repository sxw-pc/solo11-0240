import itertools
import pathlib
import sqlite3
import tempfile
import unittest

import cloudroll
from cloudroll.cli import apply_command, audit
from cloudroll.store import open_db, one, rows


class RuntimeLicenses(unittest.TestCase):
    """商业数据库驱动的运行时席位是真实的发行与恢复条件。

    验收场景：旧稳定版两台副本在运行，新制品分两阶段再启动三台；供应商合同
    共四个并发席位——一席客户自带、仅东区可用，三席运营方共享。第一阶段东区
    新副本已启动，旧版西区副本的停机回执超时（无运行时停机证明）。两种客户
    事前许可的安排从同一份本地超时记录分岔。
    """

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = open_db(str(pathlib.Path(self.temp.name) / "licenses.sqlite"))
        self.sequence = itertools.count(1)
        self.assertTrue(pathlib.Path(cloudroll.__file__).resolve().is_relative_to(
            pathlib.Path(__file__).resolve().parents[1]))

    def tearDown(self):
        self.db.close()
        self.temp.cleanup()

    def do(self, operation, **arguments):
        ordinal = next(self.sequence)
        if operation in ("artifact.plan", "artifact.revoke"):
            arguments.setdefault("event_id", f"decision-{ordinal}")
        return apply_command(self.db, operation, arguments, f"command-{ordinal}")

    def assert_audit(self):
        result = audit(self.db)
        self.assertTrue(result["verified"], result["mismatches"])

    def foundation(self, operator_seats=3, byol_seats=1):
        self.do("artifact.baseline", service="svc", api=3, generation=1)
        self.do("artifact.register", artifact_id="old", digest="oldhash", min_api=2, max_api=4)
        self.do("artifact.register", artifact_id="new", digest="newhash", min_api=2, max_api=4)
        self.do("artifact.contract", artifact_id="new", min_protocol=1, max_protocol=3)
        self.do("artifact.population", service="svc", protocol=1, count=5)
        self.do("license.bind", artifact_id="old", product="vendordb")
        self.do("license.bind", artifact_id="new", product="vendordb")
        self.assertEqual(self.do("license.grant", pool_id="byol-east", product="vendordb",
                                 region="east", entity="cust", kind="byol", seats=byol_seats),
                         "accepted")
        self.assertEqual(self.do("license.grant", pool_id="ops-shared", product="vendordb",
                                 region="*", entity="operator", kind="shared",
                                 seats=operator_seats), "accepted")
        self.do("recovery.stable", service="svc", artifact_id="old", api=3, generation=1)

    def pass_stage(self, stage_id, replicas, at):
        for replica in replicas:
            self.do("stage.receipt", receipt_id=f"ack-{stage_id}-{replica}", stage_id=stage_id,
                    replica=replica, generation=1, digest="newhash")
            self.do("stage.sample", sample_id=f"health-{stage_id}-{replica}", stage_id=stage_id,
                    replica=replica, at=at - 1, digest="newhash", healthy=True)
        self.assertEqual(self.do("stage.decide", stage_id=stage_id, at=at), "passed")

    def timeout_scenario(self):
        """两条验收分支的共同起点：旧版两台在运行并占席，第一阶段东区新副本
        已启动，旧版西区副本停机回执超时——本地只有超时记录，没有停机证明。"""
        self.foundation()
        self.assertEqual(self.do("license.acquire", lease_id="lease-old-e", replica="old-e",
                                 artifact_id="old", region="east", entity="cust",
                                 source="bootstrap"), "acquired:byol-east")
        self.assertEqual(self.do("license.acquire", lease_id="lease-old-w", replica="old-w",
                                 artifact_id="old", region="west", entity="operator",
                                 source="bootstrap"), "acquired:ops-shared")
        self.assertEqual(self.do("artifact.plan", plan_id="p1", service="svc", artifact_id="new",
                                 start_ts=1, end_ts=100, stage_count=2), "locked")
        # 发行计划锁定引用同一份席位台账的水位
        self.assertEqual(one(self.db, "SELECT ledger_seq FROM plan_license WHERE plan_id='p1'")
                         ["ledger_seq"], 2)
        self.assertEqual(self.do("stage.start", stage_id="s1", plan_id="p1",
                                 members=[{"replica": "new-e1", "generation": 1,
                                           "region": "east", "entity": "cust"}],
                                 start_ts=2, end_ts=6, ordinal=1), "started")
        self.pass_stage("s1", ["new-e1"], at=6)
        # 旧版西区副本停机回执超时：席位保持真实占用
        self.assertEqual(self.do("license.release", lease_id="lease-old-w"), "stop_proof_required")
        lease = one(self.db, "SELECT status,stop_requested FROM seat_lease WHERE id='lease-old-w'")
        self.assertEqual((lease["status"], lease["stop_requested"]), ("held", 1))

    def branch_b(self):
        """安排二：旧进程可能仍在运行，只启动已获席位的新副本，其余签推迟计划。"""
        self.timeout_scenario()
        members = [{"replica": "new-w2", "region": "west", "entity": "operator"},
                   {"replica": "new-w3", "region": "west", "entity": "operator"}]
        self.assertEqual(self.do("license.arrange", arrange_id="arr2", plan_id="p1",
                                 members=members),
                         {"started": ["new-w2"], "deferred": ["new-w3"]})
        # 安排记录幂等：同一安排号同一请求重放结论一致
        self.assertEqual(self.do("license.arrange", arrange_id="arr2", plan_id="p1",
                                 members=members),
                         {"started": ["new-w2"], "deferred": ["new-w3"]})
        deferral = one(self.db, "SELECT * FROM deferred_stage WHERE id='arr2:new-w3'")
        self.assertEqual((deferral["status"], deferral["reason"]), ("deferred", "no_seat_available"))
        self.assertEqual(self.do("stage.start", stage_id="s2", plan_id="p1",
                                 members=[{"replica": "new-w2", "generation": 1,
                                           "region": "west", "entity": "operator"}],
                                 start_ts=7, end_ts=12, ordinal=2), "started")
        self.pass_stage("s2", ["new-w2"], at=12)

    def test_branch_a_late_stop_proof_completes_original_plan(self):
        """安排一：取得旧版西区副本的运行时停机证明，回收运营方席位，
        第二阶段按原计划完成三台新版副本，最后全部停机清算。"""
        self.timeout_scenario()
        self.assertEqual(self.do("license.release", lease_id="lease-old-w",
                                 proof="rt-stop-old-w-9001"), "returned")
        self.assertEqual(self.do("license.arrange", arrange_id="arr2", plan_id="p1",
                                 members=[{"replica": "new-w2", "region": "west", "entity": "operator"},
                                          {"replica": "new-w3", "region": "west", "entity": "operator"}]),
                         {"started": ["new-w2", "new-w3"], "deferred": []})
        self.assertEqual(self.do("stage.start", stage_id="s2", plan_id="p1",
                                 members=[{"replica": "new-w2", "generation": 1,
                                           "region": "west", "entity": "operator"},
                                          {"replica": "new-w3", "generation": 1,
                                           "region": "west", "entity": "operator"}],
                                 start_ts=7, end_ts=12, ordinal=2), "started")
        self.pass_stage("s2", ["new-w2", "new-w3"], at=12)
        self.assertEqual(one(self.db, "SELECT status FROM plan WHERE id='p1'")["status"], "passed")
        # 客户看到的覆盖范围：东区自带席位仍归 old-e，运营方三席全部在用
        usage = self.do("license.usage", product="vendordb")
        self.assertEqual(usage["pools"]["byol-east"]["holders"], ["old-e"])
        self.assertEqual(usage["pools"]["ops-shared"]["held"], 3)
        self.assertEqual(sorted(usage["pools"]["ops-shared"]["holders"]),
                         ["new-e1", "new-w2", "new-w3"])
        # 全部停机清算：四个真实席位都必须凭运行时停机证明归还
        outstanding = "lease-old-e,stage:s1:new-e1,stage:s2:new-w2,stage:s2:new-w3"
        self.assertEqual(self.do("license.settle", settlement_id="final", product="vendordb"),
                         "leases_outstanding:" + outstanding)
        for lease_id, proof in [("lease-old-e", "rt-stop-old-e-9100"),
                                ("stage:s1:new-e1", "rt-stop-new-e1-9101"),
                                ("stage:s2:new-w2", "rt-stop-new-w2-9102"),
                                ("stage:s2:new-w3", "rt-stop-new-w3-9103")]:
            self.assertEqual(self.do("license.release", lease_id=lease_id, proof=proof), "returned")
        settled = self.do("license.settle", settlement_id="final", product="vendordb")
        self.assertTrue(settled.startswith("settled:"), settled)
        mark = int(settled.split(":", 1)[1])
        self.assertEqual(mark, one(self.db, "SELECT MAX(seq) AS m FROM license_ledger")["m"])
        self.assertEqual(self.do("license.settle", settlement_id="final", product="vendordb"),
                         "duplicate_settlement")
        histogram = {row["action"]: row["n"] for row in rows(
            self.db, "SELECT action,COUNT(*) AS n FROM license_ledger GROUP BY action")}
        self.assertEqual(histogram, {"acquire": 5, "stop_requested": 1, "returned": 5})
        self.assert_audit()

    def test_branch_b_missing_stop_proof_defers_remaining_replica(self):
        """安排二：旧版西区副本没有停机证明，不能假装席位空闲——保留一台旧版
        副本服务，只启动已获席位的新副本，剩余副本签推迟生效的阶段计划。"""
        self.branch_b()
        self.assertEqual(one(self.db, "SELECT status FROM plan WHERE id='p1'")["status"], "passed")
        # 缺少停机证明时保持真实占用
        lease = one(self.db, "SELECT status,stop_requested FROM seat_lease WHERE id='lease-old-w'")
        self.assertEqual((lease["status"], lease["stop_requested"]), ("held", 1))
        # 推迟的副本现在仍拿不到席位
        self.assertEqual(self.do("license.activate_deferred", defer_id="arr2:new-w3"),
                         "no_seat_available")
        # 东区专用的客户席位不能为了凑数借给西区
        self.assertEqual(self.do("license.acquire", lease_id="lease-poach", replica="poach-w",
                                 artifact_id="new", region="west", entity="cust", source="probe"),
                         "no_seat_available")
        # 真实运行的程序组合与席位归属：两台旧版之一 + 两台新版
        usage = self.do("license.usage", product="vendordb")
        self.assertEqual(usage["pools"]["byol-east"]["holders"], ["old-e"])
        self.assertEqual(sorted(usage["pools"]["ops-shared"]["holders"]),
                         ["new-e1", "new-w2", "old-w"])
        self.assertEqual(usage["pools"]["ops-shared"]["free"], 0)
        self.assert_audit()

    def test_deferred_replica_starts_after_late_proof_and_stage_retry(self):
        """旧进程迟到回执到达后：推迟生效的阶段计划被激活，此前因无席位失败的
        阶段重试成功，且沿用已持有席位不重复计数。"""
        self.branch_b()
        self.assertEqual(self.do("artifact.plan", plan_id="p2", service="svc", artifact_id="new",
                                 start_ts=101, end_ts=200), "locked")
        # 阶段重试的前置失败：推迟副本尚无席位
        self.assertEqual(self.do("stage.start", stage_id="s3", plan_id="p2",
                                 members=[{"replica": "new-w3", "generation": 1,
                                           "region": "west", "entity": "operator"}],
                                 start_ts=102, end_ts=106), "no_seat_available:new-w3")
        # 旧进程迟到回执：席位此刻才真正释放
        self.assertEqual(self.do("license.release", lease_id="lease-old-w",
                                 proof="rt-stop-old-w-9200"), "returned")
        self.assertEqual(self.do("license.activate_deferred", defer_id="arr2:new-w3"),
                         "activated:ops-shared")
        self.assertEqual(one(self.db, "SELECT status FROM deferred_stage WHERE id='arr2:new-w3'")
                         ["status"], "activated")
        # 阶段重试成功，沿用激活时取得的席位
        self.assertEqual(self.do("stage.start", stage_id="s3", plan_id="p2",
                                 members=[{"replica": "new-w3", "generation": 1,
                                           "region": "west", "entity": "operator"}],
                                 start_ts=102, end_ts=106), "started")
        usage = self.do("license.usage", product="vendordb")
        self.assertEqual(usage["pools"]["ops-shared"]["held"], 3)
        self.assertEqual(sorted(usage["pools"]["ops-shared"]["holders"]),
                         ["new-e1", "new-w2", "new-w3"])
        self.assert_audit()

    def test_orphan_replica_consumes_real_concurrency(self):
        """游离副本计入同一段时间的真实并发：纳管即占席，无席则隔离，
        停机证明归还后计划内阶段才能重试成功。"""
        self.do("artifact.baseline", service="svc", api=3, generation=1)
        self.do("artifact.register", artifact_id="old", digest="oldhash", min_api=2, max_api=4)
        self.do("artifact.register", artifact_id="new", digest="newhash", min_api=2, max_api=4)
        self.do("artifact.contract", artifact_id="new", min_protocol=1, max_protocol=3)
        self.do("artifact.population", service="svc", protocol=1, count=5)
        self.do("license.bind", artifact_id="old", product="vendordb")
        self.do("license.bind", artifact_id="new", product="vendordb")
        self.do("license.grant", pool_id="ops-east", product="vendordb", region="east",
                entity="operator", kind="shared", seats=1)
        self.do("recovery.stable", service="svc", artifact_id="old", api=3, generation=1)
        # 游离副本被纳管：占用唯一席位
        self.assertEqual(self.do("recovery.orphan", orphan_id="stray-1", service="svc",
                                 digest="oldhash", generation=1, region="east",
                                 entity="operator"), "adopted")
        self.assertIsNotNone(one(self.db, "SELECT id FROM seat_lease "
                                          "WHERE id='orphan:stray-1' AND status='held'"))
        # 计划内阶段数计划表中的目标数量没有用：真实并发已被游离副本占满
        self.do("artifact.plan", plan_id="p1", service="svc", artifact_id="new",
                start_ts=1, end_ts=10)
        self.assertEqual(self.do("stage.start", stage_id="s1", plan_id="p1",
                                 members=[{"replica": "x", "generation": 1, "region": "east",
                                           "entity": "operator"}],
                                 start_ts=2, end_ts=6), "no_seat_available:x")
        # 第二个游离副本没有席位：隔离而不是放行
        self.assertEqual(self.do("recovery.orphan", orphan_id="stray-2", service="svc",
                                 digest="oldhash", generation=1, region="east",
                                 entity="operator"), "quarantined")
        # 游离副本的运行时停机证明归还席位，阶段重试成功
        self.assertEqual(self.do("license.release", lease_id="orphan:stray-1",
                                 proof="rt-stop-stray-1"), "returned")
        self.assertEqual(self.do("stage.start", stage_id="s1", plan_id="p1",
                                 members=[{"replica": "x", "generation": 1, "region": "east",
                                           "entity": "operator"}],
                                 start_ts=2, end_ts=6), "started")
        self.assert_audit()

    def test_cross_region_and_byol_ownership_rules(self):
        """跨区租用与法律主体约束：客户自带席位不被其他客户副本占用，
        运营方共享席位不越合同地域。"""
        self.do("artifact.baseline", service="svc", api=3, generation=1)
        self.do("artifact.register", artifact_id="new", digest="newhash", min_api=2, max_api=4)
        self.do("license.bind", artifact_id="new", product="vendordb")
        self.do("license.grant", pool_id="byol-east", product="vendordb", region="east",
                entity="cust", kind="byol", seats=1)
        self.do("license.grant", pool_id="ops-east", product="vendordb", region="east",
                entity="operator", kind="shared", seats=1)
        # 西区副本：两个池都不跨区
        self.assertEqual(self.do("license.acquire", lease_id="l1", replica="r-west",
                                 artifact_id="new", region="west", entity="cust", source="probe"),
                         "no_seat_available")
        # 其他客户的副本不能占用 cust 的自带席位，但可用运营方共享池
        self.assertEqual(self.do("license.acquire", lease_id="l2", replica="r-other",
                                 artifact_id="new", region="east", entity="other-cust",
                                 source="probe"), "acquired:ops-east")
        # cust 的东区副本优先使用自己的自带席位
        self.assertEqual(self.do("license.acquire", lease_id="l3", replica="r-cust",
                                 artifact_id="new", region="east", entity="cust", source="probe"),
                         "acquired:byol-east")
        # 两池皆满
        self.assertEqual(self.do("license.acquire", lease_id="l4", replica="r-more",
                                 artifact_id="new", region="east", entity="cust", source="probe"),
                         "no_seat_available")
        # 无证明的停机请求不释放席位
        self.assertEqual(self.do("license.release", lease_id="l3"), "stop_proof_required")
        self.assertEqual(self.do("license.acquire", lease_id="l5", replica="r-more-2",
                                 artifact_id="new", region="east", entity="cust", source="probe"),
                         "no_seat_available")
        self.assert_audit()

    def test_revocation_blocks_new_seats_but_grandfathers_running(self):
        """版本撤销：新启动不得继续用旧授权，已合法运行的副本依合同保有席位，
        凭运行时停机证明归还。"""
        self.do("artifact.baseline", service="svc", api=3, generation=1)
        self.do("artifact.register", artifact_id="new", digest="newhash", min_api=2, max_api=4)
        self.do("artifact.contract", artifact_id="new", min_protocol=1, max_protocol=3)
        self.do("artifact.population", service="svc", protocol=1, count=5)
        self.do("license.bind", artifact_id="new", product="vendordb")
        self.do("license.grant", pool_id="ops", product="vendordb", region="*",
                entity="operator", kind="shared", seats=2)
        self.do("artifact.plan", plan_id="p1", service="svc", artifact_id="new",
                start_ts=1, end_ts=10)
        self.do("stage.start", stage_id="s1", plan_id="p1",
                members=[{"replica": "a", "generation": 1, "region": "east", "entity": "operator"}],
                start_ts=2, end_ts=6)
        self.do("stage.receipt", receipt_id="ack-a", stage_id="s1", replica="a",
                generation=1, digest="newhash")
        self.assertEqual(self.do("artifact.revoke", artifact_id="new", seq=7), "revoked")
        self.assertEqual(self.do("stage.decide", stage_id="s1", at=4), "blocked_revoked")
        # 存续期：已合法运行的副本仍占一席
        usage = self.do("license.usage", product="vendordb")
        self.assertEqual(usage["pools"]["ops"]["holders"], ["a"])
        # 撤销后新启动不得再取席位
        self.assertEqual(self.do("license.acquire", lease_id="l-b", replica="b",
                                 artifact_id="new", region="east", entity="operator",
                                 source="probe"), "artifact_revoked")
        # 存续副本凭运行时停机证明归还；撤销是永久的
        self.assertEqual(self.do("license.release", lease_id="stage:s1:a",
                                 proof="rt-stop-a"), "returned")
        self.assertEqual(self.do("license.acquire", lease_id="l-b2", replica="b",
                                 artifact_id="new", region="east", entity="operator",
                                 source="probe"), "artifact_revoked")
        self.assert_audit()

    def test_partial_compensation_holds_seats_until_stop_proof(self):
        """部分补偿：补偿回执不等于旧进程已退出——失败版本的席位保持占用，
        回退目标必须另取真实席位；全部补偿完成才关单，全部停机证明齐全才清算。"""
        self.do("artifact.baseline", service="svc", api=3, generation=1)
        self.do("artifact.register", artifact_id="old", digest="oldhash", min_api=2, max_api=4)
        self.do("artifact.register", artifact_id="new", digest="newhash", min_api=2, max_api=4)
        self.do("artifact.contract", artifact_id="new", min_protocol=1, max_protocol=3)
        self.do("artifact.population", service="svc", protocol=1, count=5)
        self.do("license.bind", artifact_id="old", product="vendordb")
        self.do("license.bind", artifact_id="new", product="vendordb")
        self.do("license.grant", pool_id="ops", product="vendordb", region="*",
                entity="operator", kind="shared", seats=2)
        self.do("recovery.stable", service="svc", artifact_id="old", api=3, generation=1)
        self.do("artifact.plan", plan_id="p1", service="svc", artifact_id="new",
                start_ts=1, end_ts=10)
        self.do("stage.start", stage_id="s1", plan_id="p1",
                members=[{"replica": "a", "generation": 1, "region": "east", "entity": "operator"},
                         {"replica": "b", "generation": 1, "region": "east", "entity": "operator"}],
                start_ts=2, end_ts=6)
        self.assertTrue(self.do("stage.decide", stage_id="s1", at=7).startswith("failed"))
        self.assertEqual(self.do("recovery.choose", case_id="rec-s1"), "old")
        # 新旧实例不能同时使用一个权利：a、b 的新版席位仍占用，回退目标无席可入
        self.assertEqual(self.do("recovery.compensate", receipt_id="c1", case_id="rec-s1",
                                 replica="a", generation=1, digest="oldhash",
                                 region="east", entity="operator"), "no_seat_available")
        # a 的新版进程停机证明到达，释放一席，a 的回退目标取得自己的席位
        self.assertEqual(self.do("license.release", lease_id="stage:s1:a",
                                 proof="rt-stop-a-new"), "returned")
        self.assertEqual(self.do("recovery.compensate", receipt_id="c1", case_id="rec-s1",
                                 replica="a", generation=1, digest="oldhash",
                                 region="east", entity="operator"), "recorded")
        # 部分补偿不能关单；b 的新版进程未证明退出，b 的回退目标仍无席
        self.assertEqual(self.do("recovery.close", case_id="rec-s1"), "incomplete_compensation")
        self.assertEqual(self.do("recovery.compensate", receipt_id="c2", case_id="rec-s1",
                                 replica="b", generation=1, digest="oldhash",
                                 region="east", entity="operator"), "no_seat_available")
        self.assertEqual(self.do("license.release", lease_id="stage:s1:b",
                                 proof="rt-stop-b-new"), "returned")
        self.assertEqual(self.do("recovery.compensate", receipt_id="c2", case_id="rec-s1",
                                 replica="b", generation=1, digest="oldhash",
                                 region="east", entity="operator"), "recorded")
        self.assertEqual(self.do("recovery.close", case_id="rec-s1"), "closed")
        # 全部停机清算：回退后的 old 副本仍在运行，必须凭证明归还
        self.assertEqual(self.do("license.settle", settlement_id="st", product="vendordb"),
                         "leases_outstanding:recovery:rec-s1:a,recovery:rec-s1:b")
        self.assertEqual(self.do("license.release", lease_id="recovery:rec-s1:a",
                                 proof="rt-stop-a-old"), "returned")
        self.assertEqual(self.do("license.release", lease_id="recovery:rec-s1:b",
                                 proof="rt-stop-b-old"), "returned")
        self.assertTrue(self.do("license.settle", settlement_id="st", product="vendordb")
                        .startswith("settled:"))
        self.assert_audit()

    def test_two_plans_contend_for_last_seat_across_regions(self):
        """两套计划争最后一席：双区同时启动时不能凭同一席位放行两个实例。"""
        for service in ("svcA", "svcB"):
            self.do("artifact.baseline", service=service, api=3, generation=1)
            self.do("artifact.population", service=service, protocol=1, count=3)
        self.do("artifact.register", artifact_id="new", digest="newhash", min_api=2, max_api=4)
        self.do("artifact.contract", artifact_id="new", min_protocol=1, max_protocol=3)
        self.do("license.bind", artifact_id="new", product="vendordb")
        self.do("license.grant", pool_id="ops", product="vendordb", region="*",
                entity="operator", kind="shared", seats=1)
        self.do("artifact.plan", plan_id="pa", service="svcA", artifact_id="new",
                start_ts=1, end_ts=10)
        self.do("artifact.plan", plan_id="pb", service="svcB", artifact_id="new",
                start_ts=1, end_ts=10)
        # 东区先取得最后一席（检查与写入在同一事务内，串行化后只有一方成功）
        self.assertEqual(self.do("stage.start", stage_id="sa", plan_id="pa",
                                 members=[{"replica": "ra", "generation": 1, "region": "east",
                                           "entity": "operator"}],
                                 start_ts=2, end_ts=6), "started")
        self.assertEqual(self.do("stage.start", stage_id="sb", plan_id="pb",
                                 members=[{"replica": "rb", "generation": 1, "region": "west",
                                           "entity": "operator"}],
                                 start_ts=2, end_ts=6), "no_seat_available:rb")
        self.assertEqual(one(self.db, "SELECT COUNT(*) AS n FROM seat_lease "
                                      "WHERE status='held'")["n"], 1)
        # 东区凭停机证明归还后，西区阶段重试成功
        self.assertEqual(self.do("license.release", lease_id="stage:sa:ra",
                                 proof="rt-stop-ra"), "returned")
        self.assertEqual(self.do("stage.start", stage_id="sb", plan_id="pb",
                                 members=[{"replica": "rb", "generation": 1, "region": "west",
                                           "entity": "operator"}],
                                 start_ts=2, end_ts=6), "started")
        self.assert_audit()

    def test_control_plane_retry_and_late_duplicate_proof_are_idempotent(self):
        """控制面重试与迟到重复证明：同一请求重放、同一副本重复申请、
        同一证明重复提交都不重复占席；存储层唯一索引兜底。"""
        self.do("artifact.baseline", service="svc", api=3, generation=1)
        self.do("artifact.register", artifact_id="new", digest="newhash", min_api=2, max_api=4)
        self.do("license.bind", artifact_id="new", product="vendordb")
        self.do("license.grant", pool_id="ops", product="vendordb", region="*",
                entity="operator", kind="shared", seats=1)
        # 同一 request_id 重放：结果一致，台账不追加
        args = dict(lease_id="l1", replica="r1", artifact_id="new", region="east",
                    entity="operator", source="bootstrap")
        first = apply_command(self.db, "license.acquire", args, "req-1")
        second = apply_command(self.db, "license.acquire", args, "req-1")
        self.assertEqual(first, second)
        self.assertEqual(one(self.db, "SELECT COUNT(*) AS n FROM seat_lease")["n"], 1)
        self.assertEqual(one(self.db, "SELECT COUNT(*) AS n FROM license_ledger")["n"], 1)
        # 业务层幂等：同副本同制品重复申请不重复占席
        self.assertEqual(self.do("license.acquire", lease_id="l1", replica="r1",
                                 artifact_id="new", region="east", entity="operator",
                                 source="bootstrap"), "acquired:ops")
        self.assertEqual(self.do("license.acquire", lease_id="l2", replica="r1",
                                 artifact_id="new", region="east", entity="operator",
                                 source="bootstrap"), "already_held")
        # 存储层兜底：同一副本同一制品不可能出现两条持有中的租约
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("INSERT INTO seat_lease(id,replica,artifact_id,product,region,entity,"
                            "pool_id,source,status,stop_requested) VALUES('x','r1','new',"
                            "'vendordb','east','operator','ops','probe','held',0)")
        # 迟到重复证明：相同证明幂等，不同证明冲突
        self.assertEqual(self.do("license.release", lease_id="l1", proof="rt-1"), "returned")
        self.assertEqual(self.do("license.release", lease_id="l1", proof="rt-1"), "returned")
        self.assertEqual(self.do("license.release", lease_id="l1", proof="rt-other"),
                         "lease_already_returned")
        self.assertEqual(one(self.db, "SELECT COUNT(*) AS n FROM seat_lease "
                                      "WHERE status='held'")["n"], 0)
        self.assert_audit()

    def test_pool_and_binding_validation(self):
        self.do("artifact.register", artifact_id="new", digest="newhash", min_api=2, max_api=4)
        self.assertEqual(self.do("license.bind", artifact_id="ghost", product="vendordb"),
                         "unknown_artifact")
        self.assertEqual(self.do("license.grant", pool_id="p", product="vendordb", region="east",
                                 entity="op", kind="shared", seats=0), "invalid_seats")
        self.assertEqual(self.do("license.grant", pool_id="p", product="vendordb", region="east",
                                 entity="op", kind="leased", seats=1), "invalid_kind")
        self.assertEqual(self.do("license.grant", pool_id="p", product="vendordb", region="east",
                                 entity="op", kind="shared", seats=1), "accepted")
        self.assertEqual(self.do("license.grant", pool_id="p", product="vendordb", region="east",
                                 entity="op", kind="shared", seats=1), "pool_identity_conflict")
        self.assertEqual(self.do("license.acquire", lease_id="l0", replica="r0",
                                 artifact_id="new", region="east", entity="op", source="t"),
                         "not_licensed_product")
        self.assertEqual(self.do("license.bind", artifact_id="new", product="vendordb"),
                         "accepted")
        self.assertEqual(self.do("license.bind", artifact_id="new", product="vendordb"),
                         "accepted")
        self.assertEqual(self.do("license.bind", artifact_id="new", product="otherdb"),
                         "binding_conflict")
        self.assertEqual(self.do("license.acquire", lease_id="l1", replica="r1",
                                 artifact_id="new", region="east", entity="op", source="t"),
                         "acquired:p")
        self.assertEqual(self.do("license.release", lease_id="ghost"), "unknown_lease")
        self.assert_audit()


if __name__ == "__main__":
    unittest.main()
