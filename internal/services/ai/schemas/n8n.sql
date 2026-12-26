CREATE TABLE "migrations" ("id" integer PRIMARY KEY AUTOINCREMENT NOT NULL, "timestamp" bigint NOT NULL, "name" varchar NOT NULL);
CREATE TABLE sqlite_sequence(name,seq);
CREATE TABLE "settings" ("key"	TEXT NOT NULL,"value"	TEXT NOT NULL DEFAULT '',"loadOnStartup"	boolean NOT NULL default false,PRIMARY KEY("key"));
CREATE TABLE "installed_packages" ("packageName"	char(214) NOT NULL,"installedVersion"	char(50) NOT NULL,"authorName"	char(70) NULL,"authorEmail"	char(70) NULL,"createdAt"	datetime(3) NOT NULL DEFAULT 'STRFTIME(''%Y-%m-%d %H:%M:%f'', ''NOW'')',"updatedAt"	datetime(3) NOT NULL DEFAULT 'STRFTIME(''%Y-%m-%d %H:%M:%f'', ''NOW'')',PRIMARY KEY("packageName"));
CREATE TABLE "installed_nodes" ("name"	char(200) NOT NULL,"type"	char(200) NOT NULL,"latestVersion"	INTEGER DEFAULT 1,"package"	char(214) NOT NULL,PRIMARY KEY("name"),FOREIGN KEY("package") REFERENCES "installed_packages"("packageName") ON DELETE CASCADE ON UPDATE CASCADE);
CREATE TABLE "event_destinations" ("id"	varchar(36) PRIMARY KEY NOT NULL,"destination" text NOT NULL,"createdAt"	datetime(3) NOT NULL DEFAULT 'STRFTIME(''%Y-%m-%d %H:%M:%f'', ''NOW'')',"updatedAt"	datetime(3) NOT NULL DEFAULT 'STRFTIME(''%Y-%m-%d %H:%M:%f'', ''NOW'')');
CREATE TABLE "auth_identity" (
				"userId" VARCHAR(36) REFERENCES "user" (id),
				"providerId" VARCHAR(64) NOT NULL,
				"providerType" VARCHAR(32) NOT NULL,
				"createdAt" timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
				"updatedAt" timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
				PRIMARY KEY("providerId", "providerType")
			);
CREATE TABLE "auth_provider_sync_history" (
				"id" INTEGER PRIMARY KEY AUTOINCREMENT,
				"providerType" VARCHAR(32) NOT NULL,
				"runMode" TEXT NOT NULL,
				"status" TEXT NOT NULL,
				"startedAt" DATETIME NOT NULL,
				"endedAt" DATETIME NOT NULL,
				"scanned" INTEGER NOT NULL,
				"created" INTEGER NOT NULL,
				"updated" INTEGER NOT NULL,
				"disabled" INTEGER NOT NULL,
				"error" TEXT
				
			);
CREATE TABLE "tag_entity" ("id" varchar(36) PRIMARY KEY NOT NULL, "name" varchar(24) NOT NULL, "createdAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), "updatedAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')));
CREATE TABLE "workflows_tags" ("workflowId" varchar(36) NOT NULL, "tagId" integer NOT NULL, CONSTRAINT "FK_workflows_tags_workflow_entity" FOREIGN KEY ("workflowId") REFERENCES "workflow_entity" ("id") ON DELETE CASCADE ON UPDATE NO ACTION, CONSTRAINT "FK_workflows_tags_tag_entity" FOREIGN KEY ("tagId") REFERENCES "tag_entity" ("id") ON DELETE CASCADE ON UPDATE NO ACTION, PRIMARY KEY ("workflowId", "tagId"));
CREATE INDEX "idx_workflows_tags_tag_id" ON "workflows_tags" ("tagId");
CREATE INDEX "idx_workflows_tags_workflow_id" ON "workflows_tags" ("workflowId");
CREATE TABLE "workflow_statistics" (
				"count" INTEGER DEFAULT 0,
				"latestEvent" DATETIME,
				"name" VARCHAR(128) NOT NULL,
				"workflowId" VARCHAR(36), "rootCount" INTEGER DEFAULT 0,
				PRIMARY KEY("workflowId", "name"),
				FOREIGN KEY("workflowId") REFERENCES "workflow_entity"("id") ON DELETE CASCADE
			);
CREATE TABLE "webhook_entity" ("workflowId" varchar(36) NOT NULL, "webhookPath" varchar NOT NULL, "method" varchar NOT NULL, "node" varchar NOT NULL, "webhookId" varchar, "pathLength" integer, PRIMARY KEY ("webhookPath", "method"));
CREATE INDEX "idx_webhook_entity_webhook_path_method" ON "webhook_entity" ("webhookId","method","pathLength");
CREATE TABLE "execution_data" (
				"executionId" int PRIMARY KEY NOT NULL,
				"workflowData" text NOT NULL,
				"data" text NOT NULL,
				FOREIGN KEY("executionId") REFERENCES "execution_entity" ("id") ON DELETE CASCADE
			);
CREATE UNIQUE INDEX "IDX_8f949d7a3a984759044054e89b" ON "tag_entity" ("name") ;
CREATE TABLE "workflow_history" ("versionId" varchar(36) PRIMARY KEY NOT NULL, "workflowId" varchar(36) NOT NULL, "authors" varchar(255) NOT NULL, "createdAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), "updatedAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), "nodes" text NOT NULL, "connections" text NOT NULL, CONSTRAINT "FK_1e31657f5fe46816c34be7c1b4b" FOREIGN KEY ("workflowId") REFERENCES "workflow_entity" ("id") ON DELETE CASCADE ON UPDATE NO ACTION);
CREATE INDEX "IDX_1e31657f5fe46816c34be7c1b4" ON "workflow_history" ("workflowId") ;
CREATE TABLE "credentials_entity" ("id" varchar(36) PRIMARY KEY NOT NULL, "name" varchar(128) NOT NULL, "data" text NOT NULL, "type" varchar(32) NOT NULL, "createdAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), "updatedAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), "isManaged" BOOLEAN NOT NULL DEFAULT 0);
CREATE INDEX "idx_credentials_entity_type" ON "credentials_entity" ("type") ;
CREATE TABLE "shared_credentials" ("credentialsId" varchar(36) NOT NULL, "projectId" varchar(36) NOT NULL, "role" text NOT NULL, "createdAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), "updatedAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), CONSTRAINT "FK_416f66fc846c7c442970c094ccf" FOREIGN KEY ("credentialsId") REFERENCES "credentials_entity" ("id") ON DELETE CASCADE, CONSTRAINT "FK_812c2852270da1247756e77f5a4" FOREIGN KEY ("projectId") REFERENCES "project" ("id") ON DELETE CASCADE, PRIMARY KEY ("credentialsId", "projectId"));
CREATE TABLE "shared_workflow" ("workflowId" varchar(36) NOT NULL, "projectId" varchar(36) NOT NULL, "role" text NOT NULL, "createdAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), "updatedAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), CONSTRAINT "FK_daa206a04983d47d0a9c34649ce" FOREIGN KEY ("workflowId") REFERENCES "workflow_entity" ("id") ON DELETE CASCADE, CONSTRAINT "FK_a45ea5f27bcfdc21af9b4188560" FOREIGN KEY ("projectId") REFERENCES "project" ("id") ON DELETE CASCADE, PRIMARY KEY ("workflowId", "projectId"));
CREATE TABLE "execution_metadata" ("id" integer PRIMARY KEY AUTOINCREMENT NOT NULL, "executionId" integer NOT NULL, "key" varchar(255) NOT NULL, "value" text NOT NULL, CONSTRAINT "FK_31d0b4c93fb85ced26f6005cda3" FOREIGN KEY ("executionId") REFERENCES "execution_entity" ("id") ON DELETE CASCADE);
CREATE UNIQUE INDEX "IDX_cec8eea3bf49551482ccb4933e" ON "execution_metadata" ("executionId", "key") ;
CREATE TABLE "invalid_auth_token" ("token" varchar(512) PRIMARY KEY NOT NULL, "expiresAt" datetime(3) NOT NULL);
CREATE TABLE "execution_annotations" ("id" integer PRIMARY KEY AUTOINCREMENT NOT NULL, "executionId" integer NOT NULL, "vote" varchar(6), "note" text, "createdAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), "updatedAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), CONSTRAINT "FK_97f863fa83c4786f19565084960" FOREIGN KEY ("executionId") REFERENCES "execution_entity" ("id") ON DELETE CASCADE);
CREATE UNIQUE INDEX "IDX_97f863fa83c4786f1956508496" ON "execution_annotations" ("executionId") ;
CREATE TABLE "annotation_tag_entity" ("id" varchar(16) PRIMARY KEY NOT NULL, "name" varchar(24) NOT NULL, "createdAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), "updatedAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')));
CREATE UNIQUE INDEX "IDX_ae51b54c4bb430cf92f48b623f" ON "annotation_tag_entity" ("name") ;
CREATE TABLE "execution_annotation_tags" ("annotationId" integer NOT NULL, "tagId" varchar(24) NOT NULL, CONSTRAINT "FK_c1519757391996eb06064f0e7c8" FOREIGN KEY ("annotationId") REFERENCES "execution_annotations" ("id") ON DELETE CASCADE, CONSTRAINT "FK_a3697779b366e131b2bbdae2976" FOREIGN KEY ("tagId") REFERENCES "annotation_tag_entity" ("id") ON DELETE CASCADE, PRIMARY KEY ("annotationId", "tagId"));
CREATE INDEX "IDX_a3697779b366e131b2bbdae297" ON "execution_annotation_tags" ("tagId") ;
CREATE INDEX "IDX_c1519757391996eb06064f0e7c" ON "execution_annotation_tags" ("annotationId") ;
CREATE TABLE "execution_entity" ("id" integer PRIMARY KEY AUTOINCREMENT NOT NULL, "workflowId" varchar(36) NOT NULL, "finished" boolean NOT NULL, "mode" varchar NOT NULL, "retryOf" varchar, "retrySuccessId" varchar, "startedAt" datetime, "stoppedAt" datetime, "waitTill" datetime, "status" varchar NOT NULL, "deletedAt" datetime(3), "createdAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), CONSTRAINT "FK_c4d999a5e90784e8caccf5589de" FOREIGN KEY ("workflowId") REFERENCES "workflow_entity" ("id") ON DELETE CASCADE ON UPDATE NO ACTION);
CREATE INDEX "IDX_execution_entity_stoppedAt" ON "execution_entity" ("stoppedAt") ;
CREATE INDEX "IDX_execution_entity_deletedAt" ON "execution_entity" ("deletedAt") ;
CREATE TABLE "processed_data" ("workflowId" varchar(36) NOT NULL, "context" varchar(255) NOT NULL, "createdAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), "updatedAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), "value" text NOT NULL, CONSTRAINT "FK_06a69a7032c97a763c2c7599464" FOREIGN KEY ("workflowId") REFERENCES "workflow_entity" ("id") ON DELETE CASCADE ON UPDATE NO ACTION, PRIMARY KEY ("workflowId", "context"));
CREATE TABLE "project" ("id" varchar(36) PRIMARY KEY NOT NULL, "name" varchar(255) NOT NULL, "type" varchar(36) NOT NULL, "createdAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), "updatedAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), "icon" text, "description" VARCHAR(512));
CREATE TABLE "folder" ("id" varchar(36) PRIMARY KEY NOT NULL, "name" varchar(128) NOT NULL, "parentFolderId" varchar(36), "projectId" varchar(36) NOT NULL, "createdAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), "updatedAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), CONSTRAINT "FK_a8260b0b36939c6247f385b8221" FOREIGN KEY ("projectId") REFERENCES "project" ("id") ON DELETE CASCADE, CONSTRAINT "FK_804ea52f6729e3940498bd54d78" FOREIGN KEY ("parentFolderId") REFERENCES "folder" ("id") ON DELETE CASCADE);
CREATE UNIQUE INDEX "IDX_14f68deffaf858465715995508" ON "folder" ("projectId", "id") ;
CREATE TABLE "folder_tag" ("folderId" varchar(36) NOT NULL, "tagId" varchar(36) NOT NULL, CONSTRAINT "FK_94a60854e06f2897b2e0d39edba" FOREIGN KEY ("folderId") REFERENCES "folder" ("id") ON DELETE CASCADE, CONSTRAINT "FK_dc88164176283de80af47621746" FOREIGN KEY ("tagId") REFERENCES "tag_entity" ("id") ON DELETE CASCADE, PRIMARY KEY ("folderId", "tagId"));
CREATE TABLE "insights_metadata" ("metaId" integer PRIMARY KEY NOT NULL, "workflowId" varchar(16), "projectId" varchar(36), "workflowName" varchar(128) NOT NULL, "projectName" varchar(255) NOT NULL, CONSTRAINT "FK_1d8ab99d5861c9388d2dc1cf733" FOREIGN KEY ("workflowId") REFERENCES "workflow_entity" ("id") ON DELETE SET NULL, CONSTRAINT "FK_2375a1eda085adb16b24615b69c" FOREIGN KEY ("projectId") REFERENCES "project" ("id") ON DELETE SET NULL);
CREATE UNIQUE INDEX "IDX_1d8ab99d5861c9388d2dc1cf73" ON "insights_metadata" ("workflowId") ;
CREATE TABLE "test_run" ("id" varchar(36) PRIMARY KEY NOT NULL, "workflowId" varchar(36) NOT NULL, "status" varchar NOT NULL, "errorCode" varchar, "errorDetails" text, "runAt" datetime(3), "completedAt" datetime(3), "metrics" text, "createdAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), "updatedAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), CONSTRAINT "FK_d6870d3b6e4c185d33926f423c8" FOREIGN KEY ("workflowId") REFERENCES "workflow_entity" ("id") ON DELETE CASCADE);
CREATE INDEX "IDX_d6870d3b6e4c185d33926f423c" ON "test_run" ("workflowId") ;
CREATE TABLE "scope" ("slug" varchar(128) PRIMARY KEY NOT NULL, "displayName" text, "description" text);
CREATE TABLE role_scope (
						"roleSlug" VARCHAR(128) NOT NULL,
						"scopeSlug" VARCHAR(128) NOT NULL,
						CONSTRAINT "PK_role_scope" PRIMARY KEY ("roleSlug", "scopeSlug"),
						CONSTRAINT "FK_role" FOREIGN KEY ("roleSlug") REFERENCES role ("slug") ON DELETE CASCADE ON UPDATE CASCADE,
						CONSTRAINT "FK_scope" FOREIGN KEY ("scopeSlug") REFERENCES "scope" ("slug") ON DELETE CASCADE ON UPDATE CASCADE
					);
CREATE INDEX "IDX_role_scope_scopeSlug" ON "role_scope" ("scopeSlug") ;
CREATE TABLE "user" ("id" varchar PRIMARY KEY, "email" varchar(255), "firstName" varchar(32), "lastName" varchar(32), "password" varchar, "personalizationAnswers" text, "createdAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), "updatedAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), "settings" text, "disabled" boolean NOT NULL DEFAULT (FALSE), "mfaEnabled" boolean NOT NULL DEFAULT (FALSE), "mfaSecret" text, "mfaRecoveryCodes" text, "lastActiveAt" date, "roleSlug" varchar(128) NOT NULL DEFAULT ('global:member'), CONSTRAINT "UQ_e12875dfb3b1d92d7d7c5377e22" UNIQUE ("email"), CONSTRAINT "FK_eaea92ee7bfb9c1b6cd01505d56" FOREIGN KEY ("roleSlug") REFERENCES "role" ("slug"));
CREATE TABLE "test_case_execution" ("id" varchar(36) PRIMARY KEY NOT NULL, "testRunId" varchar(36) NOT NULL, "pastExecutionId" integer, "executionId" integer, "evaluationExecutionId" integer, "status" varchar NOT NULL, "runAt" datetime(3), "completedAt" datetime(3), "errorCode" varchar, "errorDetails" text, "metrics" text, "createdAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), "updatedAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), "inputs" text, "outputs" text, CONSTRAINT "FK_dfbe194e3ebdfe49a87bc4692ca" FOREIGN KEY ("evaluationExecutionId") REFERENCES "execution_entity" ("id") ON DELETE SET NULL ON UPDATE NO ACTION, CONSTRAINT "FK_e48965fac35d0f5b9e7f51d8c44" FOREIGN KEY ("executionId") REFERENCES "execution_entity" ("id") ON DELETE SET NULL ON UPDATE NO ACTION, CONSTRAINT "FK_258d954733841d51edd826a562b" FOREIGN KEY ("pastExecutionId") REFERENCES "execution_entity" ("id") ON DELETE SET NULL ON UPDATE NO ACTION, CONSTRAINT "FK_8e4b4774db42f1e6dda3452b2af" FOREIGN KEY ("testRunId") REFERENCES "test_run" ("id") ON DELETE CASCADE ON UPDATE NO ACTION);
CREATE INDEX "IDX_8e4b4774db42f1e6dda3452b2a" ON "test_case_execution" ("testRunId") ;
CREATE TABLE "project_relation" ("projectId" varchar(36) NOT NULL, "userId" varchar NOT NULL, "role" varchar NOT NULL, "createdAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), "updatedAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), CONSTRAINT "FK_5f0643f6717905a05164090dde7" FOREIGN KEY ("userId") REFERENCES "user" ("id") ON DELETE CASCADE ON UPDATE NO ACTION, CONSTRAINT "FK_61448d56d61802b5dfde5cdb002" FOREIGN KEY ("projectId") REFERENCES "project" ("id") ON DELETE CASCADE ON UPDATE NO ACTION, CONSTRAINT "FK_c6b99592dc96b0d836d7a21db91" FOREIGN KEY ("role") REFERENCES "role" ("slug"), PRIMARY KEY ("projectId", "userId"));
CREATE INDEX "IDX_5f0643f6717905a05164090dde" ON "project_relation" ("userId") ;
CREATE INDEX "IDX_61448d56d61802b5dfde5cdb00" ON "project_relation" ("projectId") ;
CREATE TABLE "data_table" ("id" varchar(36) PRIMARY KEY NOT NULL, "name" varchar(128) NOT NULL, "projectId" varchar(36) NOT NULL, "createdAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), "updatedAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), CONSTRAINT "UQ_b23096ef747281ac944d28e8b0d" UNIQUE ("projectId", "name"), CONSTRAINT "FK_c2a794257dee48af7c9abf681de" FOREIGN KEY ("projectId") REFERENCES "project" ("id") ON DELETE CASCADE);
CREATE TABLE "data_table_column" ("id" varchar(36) PRIMARY KEY NOT NULL, "name" varchar(128) NOT NULL, "type" varchar(32) NOT NULL, "index" integer NOT NULL, "dataTableId" varchar(36) NOT NULL, "createdAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), "updatedAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), CONSTRAINT "UQ_8082ec4890f892f0bc77473a123" UNIQUE ("dataTableId", "name"), CONSTRAINT "FK_930b6e8faaf88294cef23484160" FOREIGN KEY ("dataTableId") REFERENCES "data_table" ("id") ON DELETE CASCADE);
CREATE TABLE "role" ("slug" varchar(128) PRIMARY KEY NOT NULL, "displayName" text, "description" text, "roleType" text, "systemRole" boolean NOT NULL DEFAULT (false), "createdAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), "updatedAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')));
CREATE INDEX "project_relation_role_idx" ON "project_relation" ("role") ;
CREATE INDEX "project_relation_role_project_idx" ON "project_relation" ("projectId", "role") ;
CREATE INDEX "user_role_idx" ON "user" ("roleSlug") ;
CREATE TABLE "user_api_keys" ("id" varchar(36) PRIMARY KEY NOT NULL, "userId" varchar NOT NULL, "label" varchar(100) NOT NULL, "apiKey" varchar NOT NULL, "createdAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), "updatedAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), "scopes" text, "audience" varchar NOT NULL DEFAULT ('public-api'), CONSTRAINT "UQ_63d7bbae72c767cf162d459fccd" UNIQUE ("userId", "label"), CONSTRAINT "UQ_1ef35bac35d20bdae979d917a36" UNIQUE ("apiKey"), CONSTRAINT "FK_e131705cbbc8fb589889b02d457" FOREIGN KEY ("userId") REFERENCES "user" ("id") ON DELETE CASCADE ON UPDATE NO ACTION);
CREATE TABLE "variables" ("id" varchar(36) PRIMARY KEY NOT NULL, "key" text NOT NULL, "type" text NOT NULL DEFAULT ('string'), "value" text, "projectId" varchar(36), CONSTRAINT "FK_a0f13eaa709a21b77a3a9721319" FOREIGN KEY ("projectId") REFERENCES "project" ("id") ON DELETE CASCADE);
CREATE UNIQUE INDEX "variables_project_key_unique" ON "variables" ("projectId", "key") ;
CREATE UNIQUE INDEX "variables_global_key_unique"
			 ON "variables" ("key")
			 WHERE projectId IS NULL;
CREATE TABLE "insights_raw" ("id" integer PRIMARY KEY NOT NULL, "metaId" integer NOT NULL, "type" integer NOT NULL, "value" bigint NOT NULL, "timestamp" datetime(0) NOT NULL DEFAULT (CURRENT_TIMESTAMP), CONSTRAINT "FK_d66d942bc9907488832eb0eed81" FOREIGN KEY ("metaId") REFERENCES "insights_metadata" ("metaId") ON DELETE CASCADE);
CREATE TABLE "insights_by_period" ("id" integer PRIMARY KEY NOT NULL, "metaId" integer NOT NULL, "type" integer NOT NULL, "value" bigint NOT NULL, "periodUnit" integer NOT NULL, "periodStart" datetime(0) DEFAULT (CURRENT_TIMESTAMP), CONSTRAINT "FK_e8881f2214df046dc2740260fe8" FOREIGN KEY ("metaId") REFERENCES "insights_metadata" ("metaId") ON DELETE CASCADE);
CREATE UNIQUE INDEX "IDX_a4da41795da1422f680c723e80" ON "insights_by_period" ("periodStart", "type", "periodUnit", "metaId") ;
CREATE TABLE "chat_hub_agents" ("id" varchar PRIMARY KEY NOT NULL, "name" varchar(256) NOT NULL, "description" varchar(512), "systemPrompt" text NOT NULL, "ownerId" varchar NOT NULL, "credentialId" varchar(36), "provider" varchar(16) NOT NULL, "model" varchar(64) NOT NULL, "createdAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), "updatedAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), CONSTRAINT "FK_441ba2caba11e077ce3fbfa2cd8" FOREIGN KEY ("ownerId") REFERENCES "user" ("id") ON DELETE CASCADE, CONSTRAINT "FK_9c61ad497dcbae499c96a6a78ba" FOREIGN KEY ("credentialId") REFERENCES "credentials_entity" ("id") ON DELETE SET NULL);
CREATE TABLE "chat_hub_sessions" ("id" varchar PRIMARY KEY NOT NULL, "title" varchar(256) NOT NULL, "ownerId" varchar NOT NULL, "lastMessageAt" datetime(3), "credentialId" varchar(36), "provider" varchar(16), "model" varchar(64), "workflowId" varchar(36), "createdAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), "updatedAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), "agentId" varchar(36), "agentName" varchar(128), CONSTRAINT "FK_9f9293d9f552496c40e0d1a8f80" FOREIGN KEY ("workflowId") REFERENCES "workflow_entity" ("id") ON DELETE SET NULL ON UPDATE NO ACTION, CONSTRAINT "FK_7bc13b4c7e6afbfaf9be326c189" FOREIGN KEY ("credentialId") REFERENCES "credentials_entity" ("id") ON DELETE SET NULL ON UPDATE NO ACTION, CONSTRAINT "FK_e9ecf8ede7d989fcd18790fe36a" FOREIGN KEY ("ownerId") REFERENCES "user" ("id") ON DELETE CASCADE ON UPDATE NO ACTION);
CREATE UNIQUE INDEX "IDX_UniqueRoleDisplayName" ON "role" ("displayName");
CREATE TABLE "oauth_clients" ("id" varchar PRIMARY KEY NOT NULL, "name" varchar(255) NOT NULL, "redirectUris" text NOT NULL, "grantTypes" text NOT NULL, "clientSecret" varchar(255), "clientSecretExpiresAt" bigint, "tokenEndpointAuthMethod" varchar(255) NOT NULL DEFAULT ('none'), "createdAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), "updatedAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')));
CREATE TABLE "oauth_authorization_codes" ("code" varchar(255) PRIMARY KEY NOT NULL, "clientId" varchar NOT NULL, "userId" varchar NOT NULL, "redirectUri" varchar(255) NOT NULL, "codeChallenge" varchar(255) NOT NULL, "codeChallengeMethod" varchar(255) NOT NULL, "expiresAt" bigint NOT NULL, "state" varchar(255), "used" boolean NOT NULL DEFAULT (false), "createdAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), "updatedAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), CONSTRAINT "FK_64d965bd072ea24fb6da55468cd" FOREIGN KEY ("clientId") REFERENCES "oauth_clients" ("id") ON DELETE CASCADE, CONSTRAINT "FK_aa8d3560484944c19bdf79ffa16" FOREIGN KEY ("userId") REFERENCES "user" ("id") ON DELETE CASCADE);
CREATE TABLE "oauth_access_tokens" ("token" varchar PRIMARY KEY NOT NULL, "clientId" varchar NOT NULL, "userId" varchar NOT NULL, CONSTRAINT "FK_78b26968132b7e5e45b75876481" FOREIGN KEY ("clientId") REFERENCES "oauth_clients" ("id") ON DELETE CASCADE, CONSTRAINT "FK_7234a36d8e49a1fa85095328845" FOREIGN KEY ("userId") REFERENCES "user" ("id") ON DELETE CASCADE);
CREATE TABLE "oauth_refresh_tokens" ("token" varchar(255) PRIMARY KEY NOT NULL, "clientId" varchar NOT NULL, "userId" varchar NOT NULL, "expiresAt" bigint NOT NULL, "createdAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), "updatedAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), CONSTRAINT "FK_b388696ce4d8be7ffbe8d3e4b69" FOREIGN KEY ("clientId") REFERENCES "oauth_clients" ("id") ON DELETE CASCADE, CONSTRAINT "FK_a699f3ed9fd0c1b19bc2608ac53" FOREIGN KEY ("userId") REFERENCES "user" ("id") ON DELETE CASCADE);
CREATE TABLE "oauth_user_consents" ("id" integer PRIMARY KEY NOT NULL, "userId" varchar NOT NULL, "clientId" varchar NOT NULL, "grantedAt" bigint NOT NULL, CONSTRAINT "UQ_083721d99ce8db4033e2958ebb4" UNIQUE ("userId", "clientId"), CONSTRAINT "FK_a651acea2f6c97f8c4514935486" FOREIGN KEY ("clientId") REFERENCES "oauth_clients" ("id") ON DELETE CASCADE, CONSTRAINT "FK_21e6c3c2d78a097478fae6aaefa" FOREIGN KEY ("userId") REFERENCES "user" ("id") ON DELETE CASCADE);
CREATE TABLE "workflow_dependency" ("id" integer PRIMARY KEY NOT NULL, "workflowId" varchar(36) NOT NULL, "workflowVersionId" integer NOT NULL, "dependencyType" varchar(32) NOT NULL, "dependencyKey" varchar(255) NOT NULL, "indexVersionId" smallint NOT NULL DEFAULT (1), "createdAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), "dependencyInfo" TEXT CONSTRAINT workflow_dependency_chk_dependency_info_is_json CHECK("dependencyInfo" IS NULL OR json_valid("dependencyInfo")), CONSTRAINT "FK_a4ff2d9b9628ea988fa9e7d0bf8" FOREIGN KEY ("workflowId") REFERENCES "workflow_entity" ("id") ON DELETE CASCADE);
CREATE INDEX "IDX_a4ff2d9b9628ea988fa9e7d0bf" ON "workflow_dependency" ("workflowId") ;
CREATE INDEX "IDX_e7fe1cfda990c14a445937d0b9" ON "workflow_dependency" ("dependencyType") ;
CREATE INDEX "IDX_e48a201071ab85d9d09119d640" ON "workflow_dependency" ("dependencyKey") ;
CREATE TABLE "chat_hub_messages" ("id" varchar PRIMARY KEY NOT NULL, "sessionId" varchar NOT NULL, "previousMessageId" varchar, "revisionOfMessageId" varchar, "retryOfMessageId" varchar, "type" varchar(16) NOT NULL, "name" varchar(128) NOT NULL, "content" text NOT NULL, "provider" varchar(16), "model" varchar(64), "workflowId" varchar(36), "executionId" integer, "createdAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), "updatedAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), "agentId" varchar(36), "status" varchar(16) NOT NULL DEFAULT ('success'), CONSTRAINT "FK_6afb260449dd7a9b85355d4e0c9" FOREIGN KEY ("executionId") REFERENCES "execution_entity" ("id") ON DELETE SET NULL ON UPDATE NO ACTION, CONSTRAINT "FK_1f4998c8a7dec9e00a9ab15550e" FOREIGN KEY ("revisionOfMessageId") REFERENCES "chat_hub_messages" ("id") ON DELETE CASCADE ON UPDATE NO ACTION, CONSTRAINT "FK_25c9736e7f769f3a005eef4b372" FOREIGN KEY ("retryOfMessageId") REFERENCES "chat_hub_messages" ("id") ON DELETE CASCADE ON UPDATE NO ACTION, CONSTRAINT "FK_acf8926098f063cdbbad8497fd1" FOREIGN KEY ("workflowId") REFERENCES "workflow_entity" ("id") ON DELETE SET NULL ON UPDATE NO ACTION, CONSTRAINT "FK_e5d1fa722c5a8d38ac204746662" FOREIGN KEY ("previousMessageId") REFERENCES "chat_hub_messages" ("id") ON DELETE CASCADE ON UPDATE NO ACTION, CONSTRAINT "FK_e22538eb50a71a17954cd7e076c" FOREIGN KEY ("sessionId") REFERENCES "chat_hub_sessions" ("id") ON DELETE CASCADE ON UPDATE NO ACTION);
CREATE TABLE "workflow_entity" ("id" varchar(36) PRIMARY KEY NOT NULL, "name" varchar(128) NOT NULL, "active" boolean NOT NULL, "nodes" text, "connections" text, "settings" text, "staticData" text, "pinData" text, "versionId" varchar(36), "triggerCount" integer DEFAULT (0), "meta" text, "parentFolderId" varchar(36), "createdAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), "updatedAt" datetime(3) NOT NULL DEFAULT (STRFTIME('%Y-%m-%d %H:%M:%f', 'NOW')), "isArchived" boolean NOT NULL DEFAULT (FALSE), "versionCounter" integer NOT NULL DEFAULT (1), "description" text, CONSTRAINT "FK_04a4db5906fbc5606c71448d912" FOREIGN KEY ("parentFolderId") REFERENCES "folder" ("id") ON DELETE CASCADE ON UPDATE NO ACTION);
CREATE INDEX "IDX_e10425f6ab9964c4c1623a4a03" ON "workflow_entity" ("name") ;
CREATE TRIGGER workflow_version_increment
			AFTER UPDATE ON workflow_entity
			FOR EACH ROW
			WHEN OLD."versionCounter" = NEW."versionCounter"
			BEGIN
				UPDATE workflow_entity
				SET "versionCounter" = "versionCounter" + 1
				WHERE id = NEW.id;
			END;
-- migration 1588102412422 InitialMigration1588102412422
-- migration 1592445003908 WebhookModel1592445003908
-- migration 1594825041918 CreateIndexStoppedAt1594825041918
-- migration 1607431743769 MakeStoppedAtNullable1607431743769
-- migration 1611071044839 AddWebhookId1611071044839
-- migration 1617213344594 CreateTagEntity1617213344594
-- migration 1620821879465 UniqueWorkflowNames1620821879465
-- migration 1621707690587 AddWaitColumn1621707690587
-- migration 1630330987096 UpdateWorkflowCredentials1630330987096
-- migration 1644421939510 AddExecutionEntityIndexes1644421939510
-- migration 1646992772331 CreateUserManagement1646992772331
-- migration 1648740597343 LowerCaseUserEmail1648740597343
-- migration 1652254514001 CommunityNodes1652254514001
-- migration 1652367743993 AddUserSettings1652367743993
-- migration 1652905585850 AddAPIKeyColumn1652905585850
-- migration 1654089251344 IntroducePinData1654089251344
-- migration 1658930531669 AddNodeIds1658930531669
-- migration 1659888469333 AddJsonKeyPinData1659888469333
-- migration 1660062385367 CreateCredentialsUserRole1660062385367
-- migration 1663755770892 CreateWorkflowsEditorRole1663755770892
-- migration 1664196174000 WorkflowStatistics1664196174000
-- migration 1665484192211 CreateCredentialUsageTable1665484192211
-- migration 1665754637024 RemoveCredentialUsageTable1665754637024
-- migration 1669739707124 AddWorkflowVersionIdColumn1669739707124
-- migration 1669823906993 AddTriggerCountColumn1669823906993
-- migration 1671535397530 MessageEventBusDestinations1671535397530
-- migration 1671726148419 RemoveWorkflowDataLoadedFlag1671726148419
-- migration 1673268682475 DeleteExecutionsWithWorkflows1673268682475
-- migration 1674138566000 AddStatusToExecutions1674138566000
-- migration 1674509946020 CreateLdapEntities1674509946020
-- migration 1675940580449 PurgeInvalidWorkflowConnections1675940580449
-- migration 1676996103000 MigrateExecutionStatus1676996103000
-- migration 1677237073720 UpdateRunningExecutionStatus1677237073720
-- migration 1677501636752 CreateVariables1677501636752
-- migration 1679416281777 CreateExecutionMetadataTable1679416281777
-- migration 1681134145996 AddUserActivatedProperty1681134145996
-- migration 1681134145997 RemoveSkipOwnerSetup1681134145997
-- migration 1690000000002 MigrateIntegerKeysToString1690000000002
-- migration 1690000000010 SeparateExecutionData1690000000010
-- migration 1690000000020 FixMissingIndicesFromStringIdMigration1690000000020
-- migration 1690000000030 RemoveResetPasswordColumns1690000000030
-- migration 1690000000030 AddMfaColumns1690000000030
-- migration 1691088862123 CreateWorkflowNameIndex1691088862123
-- migration 1692967111175 CreateWorkflowHistoryTable1692967111175
-- migration 1693491613982 ExecutionSoftDelete1693491613982
-- migration 1693554410387 DisallowOrphanExecutions1693554410387
-- migration 1695128658538 AddWorkflowMetadata1695128658538
-- migration 1695829275184 ModifyWorkflowHistoryNodesAndConnections1695829275184
-- migration 1700571993961 AddGlobalAdminRole1700571993961
-- migration 1705429061930 DropRoleMapping1705429061930
-- migration 1711018413374 RemoveFailedExecutionStatus1711018413374
-- migration 1711390882123 MoveSshKeysToDatabase1711390882123
-- migration 1712044305787 RemoveNodesAccess1712044305787
-- migration 1714133768519 CreateProject1714133768519
-- migration 1714133768521 MakeExecutionStatusNonNullable1714133768521
-- migration 1717498465931 AddActivatedAtUserSetting1717498465931
-- migration 1720101653148 AddConstraintToExecutionMetadata1720101653148
-- migration 1723627610222 CreateInvalidAuthTokenTable1723627610222
-- migration 1723796243146 RefactorExecutionIndices1723796243146
-- migration 1724753530828 CreateAnnotationTables1724753530828
-- migration 1724951148974 AddApiKeysTable1724951148974
-- migration 1726606152711 CreateProcessedDataTable1726606152711
-- migration 1727427440136 SeparateExecutionCreationFromStart1727427440136
-- migration 1728659839644 AddMissingPrimaryKeyOnAnnotationTagMapping1728659839644
-- migration 1729607673464 UpdateProcessedDataValueColumnToText1729607673464
-- migration 1729607673469 AddProjectIcons1729607673469
-- migration 1730386903556 CreateTestDefinitionTable1730386903556
-- migration 1731404028106 AddDescriptionToTestDefinition1731404028106
-- migration 1731582748663 MigrateTestDefinitionKeyToString1731582748663
-- migration 1732271325258 CreateTestMetricTable1732271325258
-- migration 1732549866705 CreateTestRun1732549866705
-- migration 1733133775640 AddMockedNodesColumnToTestDefinition1733133775640
-- migration 1734479635324 AddManagedColumnToCredentialsTable1734479635324
-- migration 1736172058779 AddStatsColumnsToTestRun1736172058779
-- migration 1736947513045 CreateTestCaseExecutionTable1736947513045
-- migration 1737715421462 AddErrorColumnsToTestRuns1737715421462
-- migration 1738709609940 CreateFolderTable1738709609940
-- migration 1739549398681 CreateAnalyticsTables1739549398681
-- migration 1740445074052 UpdateParentFolderIdColumn1740445074052
-- migration 1741167584277 RenameAnalyticsToInsights1741167584277
-- migration 1742918400000 AddScopesColumnToApiKeys1742918400000
-- migration 1745322634000 ClearEvaluation1745322634000
-- migration 1745587087521 AddWorkflowStatisticsRootCount1745587087521
-- migration 1745934666076 AddWorkflowArchivedColumn1745934666076
-- migration 1745934666077 DropRoleTable1745934666077
-- migration 1747824239000 AddProjectDescriptionColumn1747824239000
-- migration 1750252139166 AddLastActiveAtColumnToUser1750252139166
-- migration 1750252139166 AddScopeTables1750252139166
-- migration 1750252139167 AddRolesTables1750252139167
-- migration 1750252139168 LinkRoleToUserTable1750252139168
-- migration 1750252139170 RemoveOldRoleColumn1750252139170
-- migration 1752669793000 AddInputsOutputsToTestCaseExecution1752669793000
-- migration 1753953244168 LinkRoleToProjectRelationTable1753953244168
-- migration 1754475614601 CreateDataStoreTables1754475614601
-- migration 1754475614602 ReplaceDataStoreTablesWithDataTables1754475614602
-- migration 1756906557570 AddTimestampsToRoleAndRoleIndexes1756906557570
-- migration 1758731786132 AddAudienceColumnToApiKeys1758731786132
-- migration 1758794506893 AddProjectIdToVariableTable1758794506893
-- migration 1759399811000 ChangeValueTypesForInsights1759399811000
-- migration 1760019379982 CreateChatHubTables1760019379982
-- migration 1760020000000 CreateChatHubAgentTable1760020000000
-- migration 1760020838000 UniqueRoleNames1760020838000
-- migration 1760116750277 CreateOAuthEntities1760116750277
-- migration 1760314000000 CreateWorkflowDependencyTable1760314000000
-- migration 1760965142113 DropUnusedChatHubColumns1760965142113
-- migration 1761047826451 AddWorkflowVersionColumn1761047826451
-- migration 1761655473000 ChangeDependencyInfoToJson1761655473000
-- migration 1762177736257 AddWorkflowDescriptionColumn1762177736257
-- scopes annotationTag:create annotationTag:read annotationTag:update annotationTag:delete annotationTag:list annotationTag:* auditLogs:manage auditLogs:* banner:dismiss banner:* community:register community:* communityPackage:install communityPackage:uninstall communityPackage:update communityPackage:list communityPackage:manage communityPackage:* credential:share credential:move credential:create credential:read credential:update credential:delete credential:list credential:* externalSecretsProvider:sync externalSecretsProvider:create externalSecretsProvider:read externalSecretsProvider:update externalSecretsProvider:delete externalSecretsProvider:list externalSecretsProvider:* externalSecret:list externalSecret:use externalSecret:* eventBusDestination:test eventBusDestination:create eventBusDestination:read eventBusDestination:update eventBusDestination:delete eventBusDestination:list eventBusDestination:* ldap:sync ldap:manage ldap:* license:manage license:* logStreaming:manage logStreaming:* orchestration:read orchestration:list orchestration:* project:create project:read project:update project:delete project:list project:* saml:manage saml:* securityAudit:generate securityAudit:* sourceControl:pull sourceControl:push sourceControl:manage sourceControl:* tag:create tag:read tag:update tag:delete tag:list tag:* user:resetPassword user:changeRole user:enforceMfa user:create user:read user:update user:delete user:list user:* variable:create variable:read variable:update variable:delete variable:list variable:* projectVariable:create projectVariable:read projectVariable:update projectVariable:delete projectVariable:list projectVariable:* workersView:manage workersView:* workflow:share workflow:execute workflow:move workflow:activate workflow:deactivate workflow:create workflow:read workflow:update workflow:delete workflow:list workflow:* folder:create folder:read folder:update folder:delete folder:list folder:move folder:* insights:list insights:* oidc:manage oidc:* provisioning:manage provisioning:* dataTable:create dataTable:read dataTable:update dataTable:delete dataTable:list dataTable:readRow dataTable:writeRow dataTable:listProject dataTable:* execution:delete execution:read execution:retry execution:list execution:get execution:* workflowTags:update workflowTags:list workflowTags:* role:manage role:* mcp:manage mcp:oauth mcp:* mcpApiKey:create mcpApiKey:rotate mcpApiKey:* chatHub:manage chatHub:message chatHub:* chatHubAgent:create chatHubAgent:read chatHubAgent:update chatHubAgent:delete chatHubAgent:list chatHubAgent:* breakingChanges:list breakingChanges:* *
-- role global|global:owner|Owner|Owner|annotationTag:create annotationTag:read annotationTag:update annotationTag:delete annotationTag:list auditLogs:manage banner:dismiss community:register communityPackage:install communityPackage:uninstall communityPackage:update communityPackage:list credential:share credential:move credential:create credential:read credential:update credential:delete credential:list externalSecretsProvider:sync externalSecretsProvider:create externalSecretsProvider:read externalSecretsProvider:update externalSecretsProvider:delete externalSecretsProvider:list externalSecret:list externalSecret:use eventBusDestination:test eventBusDestination:create eventBusDestination:read eventBusDestination:update eventBusDestination:delete eventBusDestination:list ldap:sync ldap:manage license:manage logStreaming:manage orchestration:read project:create project:read project:update project:delete project:list saml:manage securityAudit:generate sourceControl:pull sourceControl:push sourceControl:manage tag:create tag:read tag:update tag:delete tag:list user:resetPassword user:changeRole user:enforceMfa user:create user:read user:update user:delete user:list variable:create variable:read variable:update variable:delete variable:list projectVariable:create projectVariable:read projectVariable:update projectVariable:delete projectVariable:list workersView:manage workflow:share workflow:execute workflow:move workflow:create workflow:read workflow:update workflow:delete workflow:list folder:create folder:read folder:update folder:delete folder:list folder:move insights:list oidc:manage provisioning:manage dataTable:create dataTable:read dataTable:update dataTable:delete dataTable:list dataTable:readRow dataTable:writeRow dataTable:listProject role:manage mcp:manage mcp:oauth mcpApiKey:create mcpApiKey:rotate chatHub:manage chatHub:message chatHubAgent:create chatHubAgent:read chatHubAgent:update chatHubAgent:delete chatHubAgent:list breakingChanges:list
-- role global|global:admin|Admin|Admin|"
-- role global|global:member|Member|Member|annotationTag:create annotationTag:read annotationTag:update annotationTag:delete annotationTag:list eventBusDestination:test eventBusDestination:list tag:create tag:read tag:update tag:list user:list variable:read variable:list dataTable:list mcp:oauth mcpApiKey:create mcpApiKey:rotate chatHub:message chatHubAgent:create chatHubAgent:read chatHubAgent:update chatHubAgent:delete chatHubAgent:list
-- role project|project:admin|Project Admin|Full control of settings, members, workflows, credentials and executions|credential:share credential:move credential:create credential:read credential:update credential:delete credential:list project:read project:update project:delete project:list sourceControl:push projectVariable:create projectVariable:read projectVariable:update projectVariable:delete projectVariable:list workflow:execute workflow:move workflow:create workflow:read workflow:update workflow:delete workflow:list folder:create folder:read folder:update folder:delete folder:list folder:move dataTable:create dataTable:read dataTable:update dataTable:delete dataTable:readRow dataTable:writeRow dataTable:listProject
-- role project|project:personalOwner|Project Owner|Project Owner|credential:share credential:move credential:create credential:read credential:update credential:delete credential:list project:read project:list workflow:share workflow:execute workflow:move workflow:create workflow:read workflow:update workflow:delete workflow:list folder:create folder:read folder:update folder:delete folder:list folder:move dataTable:create dataTable:read dataTable:update dataTable:delete dataTable:readRow dataTable:writeRow dataTable:listProject
-- role project|project:editor|Project Editor|Create, edit, and delete workflows, credentials, and executions|credential:create credential:read credential:update credential:delete credential:list project:read project:list projectVariable:create projectVariable:read projectVariable:update projectVariable:delete projectVariable:list workflow:execute workflow:create workflow:read workflow:update workflow:delete workflow:list folder:create folder:read folder:update folder:delete folder:list dataTable:create dataTable:read dataTable:update dataTable:delete dataTable:readRow dataTable:writeRow dataTable:listProject
-- role project|project:viewer|Project Viewer|Read-only access to workflows, credentials, and executions|credential:read credential:list project:read project:list projectVariable:read projectVariable:list workflow:read workflow:list folder:read folder:list dataTable:read dataTable:readRow dataTable:listProject
-- role credential|credential:owner|Credential Owner|Credential Owner|credential:share credential:move credential:read credential:update credential:delete
-- role credential|credential:user|Credential User|Credential User|credential:read
-- role workflow|workflow:owner|Workflow Owner|Workflow Owner|workflow:share workflow:execute workflow:move workflow:read workflow:update workflow:delete
-- role workflow|workflow:editor|Workflow Editor|Workflow Editor|workflow:execute workflow:read workflow:update
-- ldap {"loginEnabled":false,"loginLabel":"","connectionUrl":"","allowUnauthorizedCerts":false,"connectionSecurity":"none","connectionPort":389,"baseDn":"","bindingAdminDn":"","bindingAdminPassword":"","firstNameAttribute":"","lastNameAttribute":"","emailAttribute":"","loginIdAttribute":"","ldapIdAttribute":"","userFilter":"","synchronizationEnabled":false,"synchronizationInterval":60,"searchPageSize":0,"searchTimeout":60}
