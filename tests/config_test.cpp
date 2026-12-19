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

/* This is a test file showcasing the workflow of casbin::Config */

#include <casbin/casbin.h>
#include <gtest/gtest.h>

namespace {

std::shared_ptr<casbin::Config> GetTestConfig() { return casbin::Config::NewConfig("../../casbin/config/testdata/testini.ini"); }

TEST(TestConfig, TestDebug) {
    auto config = GetTestConfig();
    EXPECT_EQ(config->GetBool("debug"), true);
}

TEST(TestConfig, TestURL) {
    auto config = GetTestConfig();
    ASSERT_EQ(config->GetString("url"), "act.wiki");
}

TEST(TestConfig, TestRedis) {
    auto config = GetTestConfig();
    std::vector<std::string> values = config->GetStrings("redis::redis.key");
    ASSERT_EQ(std::string("push1"), values[0]);
    ASSERT_EQ(std::string("push2"), values[1]);
}

TEST(TestConfig, TestMultiLine) {
    auto config = GetTestConfig();
    ASSERT_EQ(config->GetString("multi1::name"), "r.sub==p.sub && r.obj==p.obj");
    ASSERT_EQ(config->GetString("multi2::name"), "r.sub==p.sub && r.obj==p.obj");
    ASSERT_EQ(config->GetString("multi3::name"), "r.sub==p.sub && r.obj == p.obj && keyMatch(r.act, p.act)");
    ASSERT_EQ(config->GetString("multi4::name"), "");
    ASSERT_EQ(config->GetString("multi5::name"), "r.sub==p.sub && r.obj==p.obj");
}

TEST(TestConfig, TestMultiLineFromText) {
    auto config = casbin::Config::NewConfigFromText(
        "[a]\r\n"
        "crlf = x \\  \r\n"
        "\t&& y\r\n"
        "   \n"
        "comment = x \\\n"
        "# ends the continued line\n"
        "inner = a\\b\n"
        "section = x \\\n"
        "[b]\n"
        "key = value");
    ASSERT_EQ(config->GetString("a::crlf"), "x && y");
    ASSERT_EQ(config->GetString("a::comment"), "x");
    ASSERT_EQ(config->GetString("a::inner"), "a\\b");
    ASSERT_EQ(config->GetString("a::section"), "x");
    ASSERT_EQ(config->GetString("b::key"), "value");

    try {
        casbin::Config::NewConfigFromText("[a]\nkey = value\nfoo \\\nbar\n");
        FAIL();
    } catch (const casbin::IllegalArgumentException& e) {
        ASSERT_EQ(std::string(e.what()), "parse the content error : line 3 , foo bar = ?");
    }
}

TEST(TestConfig, TestMultiLineMatcher) {
    auto model = casbin::Model::NewModelFromString(
        "[request_definition]\n"
        "r = sub, obj, act\n"
        "[policy_definition]\n"
        "p = sub, obj, act\n"
        "[policy_effect]\n"
        "e = some(where (p.eft == allow))\n"
        "[matchers]\n"
        "m = r.sub == p.sub \\\n"
        "    && keyMatch(r.obj, p.obj) \\\n"
        "    && r.act == p.act\n");
    casbin::Enforcer e(model);
    e.AddPolicy(std::vector<std::string>{"alice", "/alice_data/*", "GET"});
    ASSERT_TRUE(e.Enforce(casbin::DataList{"alice", "/alice_data/resource1", "GET"}));
    ASSERT_FALSE(e.Enforce(casbin::DataList{"alice", "/alice_data/resource1", "POST"}));
    ASSERT_FALSE(e.Enforce(casbin::DataList{"bob", "/alice_data/resource1", "GET"}));
}

} // namespace
