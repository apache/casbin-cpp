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

#include "casbin/model/evaluator.h"

#include <regex>

#include "casbin/util/util.h"

namespace casbin {

namespace {

// PrepareExpression rewrites a matcher for ExprTk: && and || become and and or, and string literals are written in
// single quotes. The content of string literals is kept unchanged.
std::string PrepareExpression(const std::string& s) {
    std::string res;
    for (size_t i = 0; i < s.size(); i++) {
        char c = s[i];
        if (c == '"' || c == '\'') {
            res += '\'';
            size_t j = i + 1;
            for (; j < s.size() && s[j] != c; j++) {
                if (s[j] == '\\' && j + 1 < s.size()) {
                    res += s[j];
                    res += s[++j];
                    continue;
                }
                if (s[j] == '\'')
                    res += '\\';
                res += s[j];
            }
            if (j < s.size())
                res += '\'';
            i = j;
        } else if ((c == '&' || c == '|') && i + 1 < s.size() && s[i + 1] == c) {
            res += c == '&' ? " and " : " or ";
            i++;
        } else {
            res += c;
        }
    }
    return res;
}

} // namespace

bool ExprtkEvaluator::Eval(const std::string& expression_string) {
    expression.register_symbol_table(symbol_table);
    if (enable_get) {
        expression.register_symbol_table(glbl_variable_symbol_table);
    }

    if (this->expression_string_ != expression_string) {
        this->expression_string_ = expression_string;
        return parser.compile(PrepareExpression(expression_string), expression);
    }

    return this->parser.error_count() == 0;
}

void ExprtkEvaluator::InitialObject(const std::string& identifier) {
    // symbol_table.add_stringvar("");
}

void ExprtkEvaluator::EnableGet(const std::string& identifier) {
    enable_get = true;
    if (identifier.empty()) {
        glbl_variable_symbol_table.add_stringvar("key_get_result", key_get_result);
    } else {
        glbl_variable_symbol_table.add_stringvar(identifier, key_get_result);
    }
}

void ExprtkEvaluator::PushObjectString(const std::string& target, const std::string& proprity, const std::string& var) {
    auto identifier = target + "." + proprity;

    this->AddIdentifier(identifier, var);
}

void ExprtkEvaluator::PushObjectJson(const std::string& target, const std::string& proprity, const nlohmann::json& var) {
    auto identifier = target + "." + proprity;
    
    // Recursively flatten JSON object into dot-notation identifiers
    if (var.is_object()) {
        for (auto& [key, value] : var.items()) {
            PushObjectJson(identifier, key, value);
        }
    } else if (var.is_string()) {
        this->AddIdentifier(identifier, var.get<std::string>());
    } else if (var.is_number()) {
        // Get as double first to preserve precision, then cast to numerical_type
        this->AddNumericIdentifier(identifier, static_cast<numerical_type>(var.get<double>()));
    } else if (var.is_boolean()) {
        this->AddNumericIdentifier(identifier, static_cast<numerical_type>(var.get<bool>() ? 1 : 0));
    }
    // For other types (arrays, null, etc.), we skip them as they're not supported in the expression evaluator
}

void ExprtkEvaluator::LoadFunctions() {
    // The built-in functions are added once and do not replace functions of the same name.
    if (built_in_functions_loaded_)
        return;
    built_in_functions_loaded_ = true;

    auto AddFunction = [this](const std::string& name, std::shared_ptr<exprtk_func_t> func) {
        if (functions_.count(name) == 0)
            this->AddFunction(name, func);
    };
    AddFunction("keyMatch", ExprtkFunctionFactory::GetExprtkFunction(ExprtkFunctionType::KeyMatch, 2));
    AddFunction("keyMatch2", ExprtkFunctionFactory::GetExprtkFunction(ExprtkFunctionType::KeyMatch2, 2));
    AddFunction("keyMatch3", ExprtkFunctionFactory::GetExprtkFunction(ExprtkFunctionType::KeyMatch3, 2));
    AddFunction("keyMatch4", ExprtkFunctionFactory::GetExprtkFunction(ExprtkFunctionType::KeyMatch4, 2));
    AddFunction("keyMatch5", ExprtkFunctionFactory::GetExprtkFunction(ExprtkFunctionType::KeyMatch5, 2));
    AddFunction("regexMatch", ExprtkFunctionFactory::GetExprtkFunction(ExprtkFunctionType::RegexMatch, 2));
    AddFunction("ipMatch", ExprtkFunctionFactory::GetExprtkFunction(ExprtkFunctionType::IpMatch, 2));
    AddFunction("keyGet", ExprtkFunctionFactory::GetExprtkFunction(ExprtkFunctionType::KeyGet, 2));
    AddFunction("keyGet2", ExprtkFunctionFactory::GetExprtkFunction(ExprtkFunctionType::KeyGet2, 3));
    AddFunction("keyGet3", ExprtkFunctionFactory::GetExprtkFunction(ExprtkFunctionType::KeyGet3, 3));
}

void ExprtkEvaluator::LoadGFunction(std::shared_ptr<RoleManager> rm, const std::string& name, int narg) {
    // The role manager can change between enforces, and the compiled expression keeps calling the same g function.
    if (auto it = functions_.find(name); it != functions_.end()) {
        auto g_function = dynamic_cast<ExprtkGFunction*>(it->second.get());
        if (g_function != nullptr && g_function->parameter_sequence == std::string(narg, 'S')) {
            g_function->UpdateRoleManager(rm);
            return;
        }
    }

    auto func = ExprtkFunctionFactory::GetExprtkFunction(ExprtkFunctionType::Gfunction, narg, rm);
    this->AddFunction(name, func);
}

void ExprtkEvaluator::ProcessFunctions(const std::string& expression) {
}

Type ExprtkEvaluator::CheckType() {
    if (parser.error_count() != 0) {
        throw parser.error();
    }
    if (expression.value() == float(0) || expression.value() == float(1)) {
        return Type::Bool;
    } else {
        return Type::Float;
    }
}

bool ExprtkEvaluator::GetBoolean() {
    return bool(this->expression);
}

float ExprtkEvaluator::GetFloat() {
    return expression.value();
}

std::string ExprtkEvaluator::GetString() {
    const numerical_type result = expression.value();
    return key_get_result;
}

void ExprtkEvaluator::Clean(AssertionMap& section, bool after_enforce) {
    if (!after_enforce) {
        return;
    }

    // The values of the section belong to one request, so they are reset before the next one. The variables stay
    // registered, so the compiled expression is kept.
    for (const auto& [key, _] : section.assertion_map) {
        std::string prefix = key + ".";
        for (auto& [name, value] : identifiers_) {
            if (name.compare(0, prefix.size(), prefix) == 0)
                value->clear();
        }
        for (auto& [name, value] : numeric_identifiers_) {
            if (name.compare(0, prefix.size(), prefix) == 0)
                *value = 0;
        }
    }
}

void ExprtkEvaluator::AddFunction(const std::string& func_name, std::shared_ptr<exprtk_func_t> func) {
    if (func == nullptr)
        return;

    auto it = functions_.find(func_name);
    if (it == functions_.end()) {
        functions_.emplace(func_name, func);
        symbol_table.add_function(func_name, *func);
        return;
    }
    if (it->second == func)
        return;

    // A symbol table cannot remove a function, so a new function of the same name goes into a new symbol table.
    it->second = func;
    this->RebuildSymbolTable();
}

void ExprtkEvaluator::RebuildSymbolTable() {
    symbol_table_t table;
    table.add_constants();
    for (const auto& [name, value] : identifiers_)
        table.add_stringvar(name, *value);
    for (const auto& [name, value] : numeric_identifiers_)
        table.add_variable(name, *value);
    for (const auto& [name, func] : functions_)
        table.add_function(name, *func);

    // The compiled expression goes before the symbol table that it points at.
    this->expression = expression_t(table);
    this->expression_string_ = "";
    this->symbol_table = table;
}

void ExprtkEvaluator::PrintSymbol() {
    std::vector<std::string> var_list;
    symbol_table.get_stringvar_list(var_list);

    printf("Current symboltable: \n");
    for (auto& var : var_list) {
        printf(" %s: %s\n", var.c_str(), symbol_table.get_stringvar(var)->ref().c_str());
    }
    printf("Current error: %s\n", parser.error().c_str());
    // printf("Current exprsio string: %s\n", parser.current_token);
    printf("Current value: %d\n", bool(this->expression));
}

std::unordered_map<std::string, std::string> ExprtkEvaluator::requestValues() const {
    std::vector<std::string> var_list;
    symbol_table.get_stringvar_list(var_list);
    std::unordered_map<std::string, std::string> result;
    for (const auto& e : var_list ) {
       if (e[0] == 'r') {
            auto token = e.substr(2, e.size() - 2);
	    auto value = symbol_table.get_stringvar("r." + token)->ref().c_str();
            result.emplace(token, value);
        }
    }
    return result;
}

const std::string* ExprtkEvaluator::GetStringValue(const std::string& identifier) const {
    auto var = symbol_table.get_stringvar(identifier);
    return var == nullptr ? nullptr : &var->ref();
}

const ExprtkGFunction* ExprtkEvaluator::GetGFunction(const std::string& name) const {
    return dynamic_cast<const ExprtkGFunction*>(symbol_table.get_generic_function(name));
}


void ExprtkEvaluator::ReleaseExpression() {
    // The compiled expression points at the symbol table's variables, so it goes before any of them.
    this->expression = expression_t(this->symbol_table);
    this->expression_string_ = "";
}

void ExprtkEvaluator::AddIdentifier(const std::string& identifier, const std::string& var) {
    auto it = identifiers_.find(identifier);
    if (it == identifiers_.end()) {
        // A request value can change from a number to a string between requests.
        if (numeric_identifiers_.count(identifier) != 0) {
            this->ReleaseExpression();
            this->symbol_table.remove_variable(identifier);
            numeric_identifiers_.erase(identifier);
        }
        it = identifiers_.emplace(identifier, std::make_unique<std::string>("")).first;
        this->symbol_table.add_stringvar(identifier, *it->second);
    }
    *it->second = var;
}

void ExprtkEvaluator::AddNumericIdentifier(const std::string& identifier, numerical_type value) {
    auto it = numeric_identifiers_.find(identifier);
    if (it == numeric_identifiers_.end()) {
        // A request value can change from a string to a number between requests.
        if (identifiers_.count(identifier) != 0) {
            this->ReleaseExpression();
            this->symbol_table.remove_stringvar(identifier);
            identifiers_.erase(identifier);
        }
        it = numeric_identifiers_.emplace(identifier, std::make_unique<numerical_type>(0)).first;
        this->symbol_table.add_variable(identifier, *it->second);
    }
    *it->second = value;
}

} // namespace casbin
