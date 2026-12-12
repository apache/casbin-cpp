/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *   https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

/* This is a test file comparing the rules filtered through the matcher index with a full scan of the policy */

#include <casbin/casbin.h>
#include <gtest/gtest.h>

#include <random>

namespace {

const std::string kRequest = R"(
[request_definition]
r = sub, obj, act

[policy_definition]
p = sub, obj, act, eft

[role_definition]
g = _, _
g2 = _, _
)";

const std::string kDomainModel = R"(
[request_definition]
r = sub, dom, obj, act

[policy_definition]
p = sub, dom, obj, act, eft

[role_definition]
g = _, _, _

[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))

[matchers]
m = g(r.sub, p.sub, r.dom) && r.dom == p.dom && r.obj == p.obj && r.act == p.act
)";

class IndexTestEnforcer : public casbin::Enforcer {
public:
    using casbin::Enforcer::Enforcer;

    void DisableMatcherIndex(bool disabled) { m_matcher_index_disabled = disabled; }

    bool HasPlan() { return m_matcher_index.HasPlan(GetModel()->m["m"].assertion_map["m"]->value, *GetModel()); }

    // UsesIndex returns whether the rules for request are filtered through the index.
    bool UsesIndex(const std::vector<std::string>& request) {
        auto model = GetModel();
        casbin::ExprtkEvaluator evaluator;
        const auto& tokens = model->m["r"].assertion_map["r"]->tokens;
        for (size_t i = 0; i < tokens.size(); i++)
            evaluator.PushObjectString("r", tokens[i].substr(2), request[i]);
        for (auto& [name, assertion] : model->m["g"].assertion_map)
            evaluator.LoadGFunction(assertion->rm, name, static_cast<int>(std::count(assertion->value.begin(), assertion->value.end(), '_')));
        std::vector<size_t> candidates;
        return m_matcher_index.Candidates(model->m["m"].assertion_map["m"]->value, *model, evaluator, candidates);
    }
};

struct Outcome {
    bool result = false;
    std::vector<std::string> explain;
    bool threw = false;
    std::string error;

    bool operator==(const Outcome& other) const { return result == other.result && explain == other.explain && threw == other.threw && error == other.error; }
};

Outcome EnforceOutcome(IndexTestEnforcer& e, const std::vector<std::string>& request) {
    Outcome outcome;
    casbin::DataVector params;
    for (const auto& value : request)
        params.push_back(value);
    try {
        outcome.result = e.EnforceEx(params, outcome.explain);
    } catch (const std::exception& ex) {
        outcome.threw = true;
        outcome.error = ex.what();
    } catch (const std::string& ex) {
        outcome.threw = true;
        outcome.error = ex;
    }
    return outcome;
}

std::string Describe(const std::vector<std::string>& values) {
    std::string s;
    for (const auto& value : values)
        s += value + ",";
    return s;
}

void TestSeed(const std::string& model_text, bool domains, bool pattern, bool indexed, uint32_t seed) {
    IndexTestEnforcer e(casbin::Model::NewModelFromString(model_text));
    if (pattern)
        e.AddNamedMatchingFunc("g", "KeyMatch", casbin::KeyMatch);

    std::mt19937 rnd(seed);
    auto intn = [&](uint32_t n) { return static_cast<int>(rnd() % n); };
    auto pick = [&](const std::string& prefix, uint32_t n) { return prefix + std::to_string(intn(n)); };
    auto subject = [&]() {
        if (pattern && intn(5) == 0)
            return std::string("u*");
        if (intn(2) == 0)
            return pick("u", 30);
        return pick("r", 20);
    };
    const std::vector<std::string> effects = {"allow", "allow", "allow", "deny", "unknown"};
    const std::vector<std::string> acts = {"read", "write", "read|write"};

    auto random_rule = [&]() {
        if (domains)
            return std::vector<std::string>{subject(), pick("d", 3), pick("o", 10), acts[intn(2)], effects[intn(5)]};
        std::string obj = pick("o", 10);
        if (intn(4) == 0)
            obj = "/" + pick("o", 10) + "/*";
        return std::vector<std::string>{subject(), obj, acts[intn(3)], effects[intn(5)]};
    };

    std::vector<std::vector<std::string>> rules;
    for (int i = 0; i < 300; i++) {
        rules.push_back(random_rule());
        e.AddPolicy(rules.back());
    }

    // Roles only inherit roles with a larger number and patterns only name users. Role::HasRole searches every path up
    // to the maximum hierarchy level without remembering visited roles, so a cyclic hierarchy would make the full scan
    // take minutes.
    auto random_link = [&]() {
        std::string from = subject();
        int to = intn(20);
        if (from[0] == 'r') {
            int k = std::stoi(from.substr(1));
            if (k == 19)
                from = pick("u", 30);
            else
                to = k + 1 + intn(19 - k);
        }
        return std::vector<std::string>{from, "r" + std::to_string(to)};
    };

    std::vector<std::vector<std::string>> links;
    for (int i = 0; i < 100; i++) {
        links.push_back(random_link());
        if (domains)
            links.back().push_back(pick("d", 3));
        e.AddGroupingPolicy(links.back());
    }
    if (!domains) {
        for (int i = 0; i < 20; i++)
            e.AddNamedGroupingPolicy("g2", {pick("o", 10), pick("o", 10)});
    }

    ASSERT_EQ(e.HasPlan(), indexed) << "seed " << seed;

    int used = 0;
    for (int i = 0; i < 100; i++) {
        std::string obj = pick("o", 10);
        if (intn(3) == 0)
            obj = "/" + pick("o", 10) + "/x";
        std::vector<std::string> request;
        if (domains)
            request = {subject(), pick("d", 3), obj, acts[intn(2)]};
        else
            request = {subject(), obj, acts[intn(2)]};
        if (intn(10) == 0)
            request[0] = "nobody";

        e.DisableMatcherIndex(true);
        Outcome want = EnforceOutcome(e, request);
        e.DisableMatcherIndex(false);
        Outcome got = EnforceOutcome(e, request);
        ASSERT_TRUE(want == got) << "seed " << seed << ", request " << Describe(request) << ": full scan " << want.result << " " << Describe(want.explain) << " "
                                 << want.error << ", indexed " << got.result << " " << Describe(got.explain) << " " << got.error;
        if (e.UsesIndex(request))
            used++;

        if (intn(20) == 0)
            e.RemoveGroupingPolicy(links[intn(static_cast<uint32_t>(links.size()))]);
        if (intn(20) == 0)
            e.RemovePolicy(rules[intn(static_cast<uint32_t>(rules.size()))]);
        if (intn(20) == 0) {
            size_t k = intn(static_cast<uint32_t>(rules.size()));
            auto rule = random_rule();
            if (e.UpdatePolicy(rules[k], rule))
                rules[k] = rule;
        }
    }

    if (indexed && !pattern)
        ASSERT_GT(used, 0) << "seed " << seed;
    if (pattern)
        ASSERT_EQ(used, 0) << "seed " << seed;
}

TEST(TestMatcherIndex, TestMatchesFullScan) {
    struct Case {
        std::string name;
        std::string model;
        bool domains;
        bool pattern;
        bool indexed;
    };
    std::vector<Case> cases = {
        {"rbac", kRequest + R"(
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act)", false, false, true},
        {"deny", kRequest + R"(
[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act)", false, false, true},
        {"deny-override", kRequest + R"(
[policy_effect]
e = !some(where (p.eft == deny))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act)", false, false, true},
        {"priority", kRequest + R"(
[policy_effect]
e = priority(p.eft) || deny
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act)", false, false, true},
        {"resource-roles", kRequest + R"(
[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))
[matchers]
m = g(r.sub, p.sub) && g2(r.obj, p.obj) && r.act == p.act)", false, false, true},
        {"keymatch", kRequest + R"(
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = (g(r.sub, p.sub) && keyMatch(r.obj, p.obj)) && r.act != "none" && p.act == r.act)", false, false, true},
        {"regexmatch", kRequest + R"(
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = (g(r.sub, p.sub) && keyMatch(r.obj, p.obj)) && regexMatch(r.act, p.act))", false, false, false},
        {"equality", kRequest + R"(
[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))
[matchers]
m = p.sub == r.sub && r.obj == p.obj && r.act == p.act)", false, false, true},
        {"disjunction", kRequest + R"(
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj || r.sub == "u1")", false, false, false},
        {"pattern", kRequest + R"(
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && keyMatch(r.obj, p.obj) && r.act == p.act)", false, true, true},
        {"domains", kDomainModel, true, false, true},
    };

    for (const auto& c : cases) {
        SCOPED_TRACE(c.name);
        for (uint32_t seed = 0; seed < 3; seed++)
            TestSeed(c.model, c.domains, c.pattern, c.indexed, seed);
    }
}

TEST(TestMatcherIndex, TestPlans) {
    std::vector<std::pair<std::string, bool>> cases = {
        {"g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act", true},
        {"(g(r.sub, p.sub) && r.obj == p.obj) && keyMatch(r.act, 'x&&y')", true},
        {"r.sub == \"alice\" && p.sub == r.sub", true},
        {"g(r.sub, p.sub, 'd1') && r.obj == p.obj", true},
        {"r.sub != p.sub && r.obj == p.obj", true},
        {"r.sub != p.sub && r.obj == 'data1'", false},
        {"g(r.sub, p.sub) && r.obj == p.obj || r.sub == 'u1'", false},
        {"g(r.sub, p.sub) && r.obj == p.obj | r.sub == 'u1'", false},
        {"g(r.sub, p.sub) and r.obj == p.obj", false},
        {"g(r.sub, p.sub) && r.obj == p.obj nand r.act == p.act", false},
        {"g(r.sub, p.sub) && r.obj == p.obj ? 1 : 0", false},
        {"g(r.sub, p.sub) && regexMatch(r.act, p.act)", false},
        {"g(r.sub, p.sub) && ipMatch(r.obj, p.obj)", false},
        {"g(p.sub, r.sub) && r.obj == p.obj", false},
        {"g(r.sub, p.sub, p.act) && r.obj == p.obj", false},
        {"r.sub == p.sub && r.obj == p.obj == r.act", false},
        {"r.sub == p.sub && r.obj == p.obj && eval(p.act)", false},
    };

    IndexTestEnforcer e(casbin::Model::NewModelFromString(kRequest + R"(
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act)"));
    for (const auto& [matcher, indexed] : cases) {
        auto model = e.GetModel();
        model->m["m"].assertion_map["m"]->value = matcher;
        EXPECT_EQ(e.HasPlan(), indexed) << matcher;
    }
}

// A matcher term that raises an error is evaluated for every rule, because ExprTk evaluates both sides of "and", so
// such matchers are not indexed.
TEST(TestMatcherIndex, TestRaisingTermIsNotIndexed) {
    IndexTestEnforcer e(casbin::Model::NewModelFromString(kRequest + R"(
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && ipMatch(r.obj, p.obj))"));
    e.AddPolicy({"bob", "not-an-ip", "read", "allow"});
    for (int i = 0; i < 20; i++)
        e.AddPolicy({"alice", "10.0.0." + std::to_string(i), "read", "allow"});

    EXPECT_FALSE(e.HasPlan());
    EXPECT_THROW(e.Enforce({"alice", "10.0.0.1", "read"}), casbin::IllegalArgumentException);
}

} // namespace
