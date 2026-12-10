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

TEST(TestConfig, TestMultiLineValue) {
    auto config = casbin::Config::NewConfigFromText(
        "[matchers]\n"
        "m = r.sub == p.sub && r.obj == p.obj \\\n"
        "    && r.act == p.act\n");
    ASSERT_EQ(config->GetString("matchers::m"), "r.sub == p.sub && r.obj == p.obj && r.act == p.act");
}

TEST(TestConfig, TestMultiLineValueWithSeveralContinuations) {
    auto config = casbin::Config::NewConfigFromText(
        "[matchers]\n"
        "m = r.sub == p.sub \\\n"
        "&& r.obj == p.obj \\\n"
        "   \\\n"
        "&& r.act == p.act\n"
        "e = some(where (p.eft == allow))\n");
    ASSERT_EQ(config->GetString("matchers::m"), "r.sub == p.sub && r.obj == p.obj && r.act == p.act");
    ASSERT_EQ(config->GetString("matchers::e"), "some(where (p.eft == allow))");
}

TEST(TestConfig, TestMultiLineValueWithWindowsLineEndings) {
    auto config = casbin::Config::NewConfigFromText(
        "[matchers]\r\n"
        "m = r.sub == p.sub && r.obj == p.obj \\   \r\n"
        "\t&& r.act == p.act\r\n");
    ASSERT_EQ(config->GetString("matchers::m"), "r.sub == p.sub && r.obj == p.obj && r.act == p.act");
}

TEST(TestConfig, TestMultiLineValueAtEndOfText) {
    auto config = casbin::Config::NewConfigFromText(
        "[matchers]\n"
        "m = r.sub == p.sub \\\n"
        "&& r.obj == p.obj \\");
    ASSERT_EQ(config->GetString("matchers::m"), "r.sub == p.sub && r.obj == p.obj");
}

TEST(TestConfig, TestMultiLineValueEndedByBlankLineCommentOrSection) {
    auto config = casbin::Config::NewConfigFromText(
        "[multi]\n"
        "blank = a && \\\n"
        "\n"
        "comment = b && \\\n"
        "# a comment\n"
        "section = c && \\\n"
        "[other]\n"
        "key = value\n");
    ASSERT_EQ(config->GetString("multi::blank"), "a &&");
    ASSERT_EQ(config->GetString("multi::comment"), "b &&");
    ASSERT_EQ(config->GetString("multi::section"), "c &&");
    ASSERT_EQ(config->GetString("other::key"), "value");
}

TEST(TestConfig, TestBackslashInsideValue) {
    auto config = casbin::Config::NewConfigFromText(
        "[matchers]\n"
        "m = keyMatch(r.obj, \"/foo\\\\*\")\n"
        "n = a\\b\n");
    ASSERT_EQ(config->GetString("matchers::m"), "keyMatch(r.obj, \"/foo\\\\*\")");
    ASSERT_EQ(config->GetString("matchers::n"), "a\\b");
}

TEST(TestConfig, TestBlankLinesWithWhitespace) {
    auto config = casbin::Config::NewConfigFromText(
        "[section]\n"
        "   \n"
        "key = value\n"
        "\t\n");
    ASSERT_EQ(config->GetString("section::key"), "value");
}

TEST(TestConfig, TestLineWithoutSeparatorStillFails) {
    try {
        casbin::Config::NewConfigFromText("[section]\nkey = value\nfoo \\\nbar\n");
        FAIL();
    } catch (const casbin::IllegalArgumentException&) {
    }
}

TEST(TestConfig, TestMultiLineMatcherEnforcement) {
    const std::string text =
        "[request_definition]\n"
        "r = sub, obj, act\n"
        "[policy_definition]\n"
        "p = sub, obj, act\n"
        "[policy_effect]\n"
        "e = some(where (p.eft == allow))\n"
        "[matchers]\n"
        "m = r.sub == p.sub \\\n"
        "    && r.obj == p.obj \\\n"
        "    && r.act == p.act\n";

    casbin::Enforcer e(casbin::Model::NewModelFromString(text));
    e.AddPolicy(std::vector<std::string>{"alice", "data1", "read"});

    ASSERT_EQ(e.Enforce({"alice", "data1", "read"}), true);
    ASSERT_EQ(e.Enforce({"alice", "data1", "write"}), false);
    ASSERT_EQ(e.Enforce({"alice", "data2", "read"}), false);
    ASSERT_EQ(e.Enforce({"bob", "data1", "read"}), false);
}

} // namespace
