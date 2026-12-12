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

#ifndef CASBIN_CPP_MODEL_MATCHER_INDEX
#define CASBIN_CPP_MODEL_MATCHER_INDEX

#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

#include "./evaluator.h"
#include "./model.h"

namespace casbin {

// MatcherIndex finds the rules that a matcher can match for a request, so that the other rules are not evaluated.
// A matcher is indexed when it is a conjunction of terms that cannot raise an error, because ExprTk evaluates every
// term of "and": g(r.x, p.y[, domain]) and keyMatch() calls and == or != comparisons of request values, policy
// values and string literals. g(r.x, p.y[, domain]) holds only for the p.y in the roles linked to r.x, and
// r.x == p.y only for p.y equal to r.x.
class MatcherIndex {
public:
    // min_policy_size is the smallest policy that is filtered through the index; scanning fewer rules costs less than
    // finding the candidates.
    static const size_t min_policy_size = 16;

    // Candidates sets candidates to the positions, in policy order, of the rules that the matcher can match for the
    // request held by evaluator. It returns false when every rule has to be evaluated.
    bool Candidates(const std::string& exp_string, Model& model, const ExprtkEvaluator& evaluator, std::vector<size_t>& candidates);

    // HasPlan returns whether the rules of the matcher can be filtered through the index.
    bool HasPlan(const std::string& exp_string, Model& model);

    void Reset();

private:
    struct Term {
        std::string g_name;
        std::string request_identifier;
        int policy_index = -1;
        bool has_domain = false;
        std::string domain_identifier;
        std::string domain_literal;
    };

    struct Plan {
        std::vector<std::string> r_tokens;
        std::vector<std::string> p_tokens;
        std::vector<Term> terms;
    };

    struct FieldIndex {
        const PoliciesValues* policy = nullptr;
        uint64_t version = 0;
        size_t size = 0;
        bool valid = false;
        std::unordered_map<std::string, std::vector<size_t>> buckets;
    };

    std::unordered_map<std::string, Plan> m_plans;
    std::unordered_map<int, FieldIndex> m_field_indexes;

    const Plan* GetPlan(const std::string& exp_string, Model& model);
    const FieldIndex& GetFieldIndex(int field, const PoliciesValues& policy, size_t token_count);
};

} // namespace casbin

#endif
