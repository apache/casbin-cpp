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

#include "casbin/pch.h"

#include "casbin/model/matcher_index.h"

#include <algorithm>
#include <typeinfo>

#include "casbin/rbac/default_role_manager.h"

namespace casbin {

namespace {

const char* const kSpaces = " \t\n\v\f\r";

std::string TrimSpaces(const std::string& s) {
    size_t begin = s.find_first_not_of(kSpaces);
    if (begin == std::string::npos)
        return "";
    size_t end = s.find_last_not_of(kSpaces);
    return s.substr(begin, end - begin + 1);
}

// SkipLiteral returns the position of the quote that closes the string literal opened at i, or npos.
size_t SkipLiteral(const std::string& s, size_t i) {
    char quote = s[i];
    for (size_t j = i + 1; j < s.size(); j++) {
        if (s[j] == '\\')
            j++;
        else if (s[j] == quote)
            return j;
    }
    return std::string::npos;
}

// SplitTopLevelConjuncts splits s at the && operators outside parentheses and string literals.
bool SplitTopLevelConjuncts(const std::string& s, std::vector<std::string>& conjuncts) {
    conjuncts.clear();
    int depth = 0;
    size_t start = 0;
    for (size_t i = 0; i < s.size(); i++) {
        char c = s[i];
        if (c == '"' || c == '\'') {
            i = SkipLiteral(s, i);
            if (i == std::string::npos)
                return false;
        } else if (c == '(' || c == '[' || c == '{') {
            depth++;
        } else if (c == ')' || c == ']' || c == '}') {
            if (--depth < 0)
                return false;
        } else if (c == '&' && depth == 0 && i + 1 < s.size() && s[i + 1] == '&') {
            conjuncts.push_back(TrimSpaces(s.substr(start, i - start)));
            i++;
            start = i + 1;
        }
    }
    if (depth != 0)
        return false;
    conjuncts.push_back(TrimSpaces(s.substr(start)));
    return true;
}

// TrimOuterParentheses removes the parentheses that enclose the whole expression.
std::string TrimOuterParentheses(std::string s) {
    while (s.size() >= 2 && s.front() == '(' && s.back() == ')') {
        int depth = 0;
        for (size_t i = 0; i + 1 < s.size(); i++) {
            if (s[i] == '"' || s[i] == '\'') {
                i = SkipLiteral(s, i);
                if (i == std::string::npos)
                    return s;
            } else if (s[i] == '(') {
                depth++;
            } else if (s[i] == ')') {
                depth--;
            }
            if (depth == 0)
                return s;
        }
        s = TrimSpaces(s.substr(1, s.size() - 2));
    }
    return s;
}

enum class OperandKind { Invalid, Request, Policy, Literal };

struct Operand {
    OperandKind kind = OperandKind::Invalid;
    std::string text;
    int index = -1;
};

// ParseOperand reads a request value r.x, a policy value p.x or a string literal without escapes.
Operand ParseOperand(const std::string& s, const std::vector<std::string>& r_tokens, const std::vector<std::string>& p_tokens) {
    Operand operand;
    operand.text = s;
    if (s.size() >= 2 && (s[0] == '"' || s[0] == '\'') && s.back() == s[0]) {
        if (s.find_first_of("\"'\\", 1) == s.size() - 1) {
            operand.kind = OperandKind::Literal;
            operand.text = s.substr(1, s.size() - 2);
        }
        return operand;
    }
    if (s.size() < 3 || (s[0] != 'r' && s[0] != 'p') || s[1] != '.')
        return operand;

    const std::vector<std::string>& tokens = s[0] == 'r' ? r_tokens : p_tokens;
    std::string token = s;
    token[1] = '_';
    auto it = std::find(tokens.begin(), tokens.end(), token);
    if (it != tokens.end()) {
        operand.kind = s[0] == 'r' ? OperandKind::Request : OperandKind::Policy;
        operand.index = static_cast<int>(it - tokens.begin());
    }
    return operand;
}

// SplitArguments splits the arguments of a call at the commas outside string literals.
bool SplitArguments(const std::string& s, std::vector<std::string>& args) {
    args.clear();
    size_t start = 0;
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] == '"' || s[i] == '\'') {
            i = SkipLiteral(s, i);
            if (i == std::string::npos)
                return false;
        } else if (s[i] == ',') {
            args.push_back(TrimSpaces(s.substr(start, i - start)));
            start = i + 1;
        }
    }
    args.push_back(TrimSpaces(s.substr(start)));
    return true;
}

// FindComparison returns the position of the only == or != outside string literals, or npos.
size_t FindComparison(const std::string& s) {
    size_t found = std::string::npos;
    for (size_t i = 0; i + 1 < s.size(); i++) {
        if (s[i] == '"' || s[i] == '\'') {
            i = SkipLiteral(s, i);
            if (i == std::string::npos)
                return std::string::npos;
        } else if ((s[i] == '=' || s[i] == '!') && s[i + 1] == '=') {
            if (found != std::string::npos)
                return std::string::npos;
            found = i;
            i++;
        }
    }
    return found;
}

} // namespace

const MatcherIndex::Plan* MatcherIndex::GetPlan(const std::string& exp_string, Model& model) {
    auto r_sec = model.m.find("r");
    auto p_sec = model.m.find("p");
    if (r_sec == model.m.end() || p_sec == model.m.end())
        return nullptr;
    auto r_ast = r_sec->second.assertion_map.find("r");
    auto p_ast = p_sec->second.assertion_map.find("p");
    if (r_ast == r_sec->second.assertion_map.end() || p_ast == p_sec->second.assertion_map.end() || !r_ast->second || !p_ast->second)
        return nullptr;
    const std::vector<std::string>& r_tokens = r_ast->second->tokens;
    const std::vector<std::string>& p_tokens = p_ast->second->tokens;

    auto it = m_plans.find(exp_string);
    if (it != m_plans.end() && it->second.r_tokens == r_tokens && it->second.p_tokens == p_tokens)
        return it->second.terms.empty() ? nullptr : &it->second;

    Plan plan;
    plan.r_tokens = r_tokens;
    plan.p_tokens = p_tokens;

    auto g_sec = model.m.find("g");
    std::vector<std::string> conjuncts;
    bool ok = SplitTopLevelConjuncts(exp_string, conjuncts);
    std::vector<std::string> args;
    for (size_t i = 0; ok && i < conjuncts.size(); i++) {
        std::string conjunct = TrimOuterParentheses(conjuncts[i]);
        std::vector<std::string> inner;
        if (SplitTopLevelConjuncts(conjunct, inner) && inner.size() > 1) {
            conjuncts.insert(conjuncts.end(), inner.begin(), inner.end());
            continue;
        }

        size_t op = FindComparison(conjunct);
        if (op != std::string::npos) {
            Operand left = ParseOperand(TrimSpaces(conjunct.substr(0, op)), r_tokens, p_tokens);
            Operand right = ParseOperand(TrimSpaces(conjunct.substr(op + 2)), r_tokens, p_tokens);
            ok = left.kind != OperandKind::Invalid && right.kind != OperandKind::Invalid;
            if (ok && conjunct[op] == '=') {
                if (left.kind == OperandKind::Policy && right.kind == OperandKind::Request)
                    std::swap(left, right);
                if (left.kind == OperandKind::Request && right.kind == OperandKind::Policy) {
                    Term term;
                    term.request_identifier = left.text;
                    term.policy_index = right.index;
                    plan.terms.push_back(term);
                }
            }
            continue;
        }

        size_t open = conjunct.find('(');
        ok = open != std::string::npos && conjunct.back() == ')' && SplitArguments(conjunct.substr(open + 1, conjunct.size() - open - 2), args);
        if (!ok)
            break;
        std::string name = TrimSpaces(conjunct.substr(0, open));
        std::vector<Operand> operands;
        for (const std::string& arg : args) {
            operands.push_back(ParseOperand(arg, r_tokens, p_tokens));
            ok = ok && operands.back().kind != OperandKind::Invalid;
        }
        if (!ok)
            break;

        if (name == "keyMatch") {
            ok = operands.size() == 2;
            continue;
        }

        ok = g_sec != model.m.end() && g_sec->second.assertion_map.count(name) != 0 && (operands.size() == 2 || operands.size() == 3) &&
             operands[0].kind == OperandKind::Request && operands[1].kind == OperandKind::Policy &&
             (operands.size() == 2 || operands[2].kind == OperandKind::Request || operands[2].kind == OperandKind::Literal);
        if (!ok)
            break;
        Term term;
        term.g_name = name;
        term.request_identifier = operands[0].text;
        term.policy_index = operands[1].index;
        if (operands.size() == 3) {
            term.has_domain = true;
            if (operands[2].kind == OperandKind::Request)
                term.domain_identifier = operands[2].text;
            else
                term.domain_literal = operands[2].text;
        }
        plan.terms.push_back(term);
    }
    if (!ok)
        plan.terms.clear();

    Plan& stored = m_plans[exp_string] = std::move(plan);
    return stored.terms.empty() ? nullptr : &stored;
}

bool MatcherIndex::HasPlan(const std::string& exp_string, Model& model) {
    return GetPlan(exp_string, model) != nullptr;
}

const MatcherIndex::FieldIndex& MatcherIndex::GetFieldIndex(int field, const PoliciesValues& policy, size_t token_count) {
    FieldIndex& idx = m_field_indexes[field];
    if (idx.policy == &policy && idx.version == policy.version() && idx.size == policy.size())
        return idx;

    idx.policy = &policy;
    idx.version = policy.version();
    idx.size = policy.size();
    idx.valid = true;
    idx.buckets.clear();
    for (size_t i = 0; i < policy.size(); i++) {
        const PolicyValues& rule = policy.at(i);
        if (rule.size() != token_count) {
            idx.valid = false;
            idx.buckets.clear();
            break;
        }
        idx.buckets[rule[field]].push_back(i);
    }
    return idx;
}

bool MatcherIndex::Candidates(const std::string& exp_string, Model& model, const ExprtkEvaluator& evaluator, std::vector<size_t>& candidates) {
    candidates.clear();
    const Plan* plan = GetPlan(exp_string, model);
    if (plan == nullptr)
        return false;
    const PoliciesValues& policy = model.m["p"].assertion_map["p"]->policy;
    if (policy.is_hash() || policy.size() < min_policy_size)
        return false;

    // Every term is checked, even after one without candidates: a g term whose role manager is not supported could
    // raise an error in a rule that the index leaves out.
    const FieldIndex* best = nullptr;
    std::vector<std::string> best_names;
    size_t best_count = 0;
    std::vector<std::string> names;
    std::vector<std::string> domain;
    for (const Term& term : plan->terms) {
        const std::string* value = evaluator.GetStringValue(term.request_identifier);
        if (value == nullptr)
            return false;

        names.assign(1, *value);
        if (!term.g_name.empty()) {
            const ExprtkGFunction* g = evaluator.GetGFunction(term.g_name);
            if (g == nullptr)
                return false;
            const std::shared_ptr<RoleManager>& rm = g->GetRoleManager();
            if (rm != nullptr) {
                if (typeid(*rm) != typeid(DefaultRoleManager))
                    return false;
                domain.clear();
                if (term.has_domain) {
                    if (term.domain_identifier.empty()) {
                        domain.push_back(term.domain_literal);
                    } else {
                        const std::string* domain_value = evaluator.GetStringValue(term.domain_identifier);
                        if (domain_value == nullptr)
                            return false;
                        domain.push_back(*domain_value);
                    }
                }
                if (!static_cast<const DefaultRoleManager&>(*rm).GetLinkedRoles(*value, domain, names))
                    return false;
            }
        }

        const FieldIndex& idx = GetFieldIndex(term.policy_index, policy, plan->p_tokens.size());
        if (!idx.valid)
            return false;
        size_t count = 0;
        for (const std::string& name : names) {
            auto bucket = idx.buckets.find(name);
            if (bucket != idx.buckets.end())
                count += bucket->second.size();
        }
        if (best == nullptr || count < best_count) {
            best = &idx;
            best_names.swap(names);
            best_count = count;
        }
    }

    candidates.reserve(best_count);
    bool merged = false;
    for (const std::string& name : best_names) {
        auto bucket = best->buckets.find(name);
        if (bucket == best->buckets.end())
            continue;
        if (!candidates.empty())
            merged = true;
        candidates.insert(candidates.end(), bucket->second.begin(), bucket->second.end());
    }
    if (merged)
        std::sort(candidates.begin(), candidates.end());
    return true;
}

void MatcherIndex::Reset() {
    m_plans.clear();
    m_field_indexes.clear();
}

} // namespace casbin
