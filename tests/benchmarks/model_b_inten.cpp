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

/* This is an intensive test file for benchmarking the performance of casbin::Model */

#include <benchmark/benchmark.h>
#include <casbin/casbin.h>

#include "config_path.h"


 static void BenchmarkRBACModelWithDomainPatternLarge(benchmark::State& state) {
     casbin::Enforcer e(rbac_with_pattern_large_scale_model_path, rbac_with_pattern_large_scale_policy_path);
    
     e.AddNamedMatchingFunc("g", "", casbin::KeyMatch4);

     casbin::DataList params = {"staffUser1001", "/orgs/1/sites/site001", "App001.Module001.Action1001"};

     for (auto _ : state) e.Enforce(params);
 }

 BENCHMARK(BenchmarkRBACModelWithDomainPatternLarge);


