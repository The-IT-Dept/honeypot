CREATE TABLE "migrations" ("id" integer PRIMARY KEY AUTOINCREMENT NOT NULL, "timestamp" bigint NOT NULL, "name" varchar NOT NULL);
CREATE TABLE sqlite_sequence(name,seq);
CREATE TABLE "chat_message" ("id" varchar PRIMARY KEY NOT NULL, "role" varchar NOT NULL, "chatflowid" varchar NOT NULL, "content" text NOT NULL, "sourceDocuments" text, "usedTools" text, "fileAnnotations" text, "fileUploads" text, "createdDate" datetime NOT NULL DEFAULT (datetime('now')), "chatType" VARCHAR NOT NULL DEFAULT 'INTERNAL', "chatId" VARCHAR NOT NULL, "memoryType" VARCHAR, "sessionId" VARCHAR, "leadEmail" TEXT, "agentReasoning" TEXT, "action" TEXT, "artifacts" TEXT, "followUpPrompts" TEXT, "executionId" varchar);
CREATE INDEX "IDX_e574527322272fd838f4f0f3d3" ON "chat_message" ("chatflowid") ;
CREATE TABLE "chat_message_feedback" ("id" varchar PRIMARY KEY NOT NULL, "chatflowid" varchar NOT NULL, "chatId" varchar NOT NULL, "messageId" varchar NOT NULL, "rating" varchar NOT NULL, "content" text, "createdDate" datetime NOT NULL DEFAULT (datetime('now')));
CREATE TABLE "upsert_history" ("id" varchar PRIMARY KEY NOT NULL, "chatflowid" varchar NOT NULL, "result" text NOT NULL, "flowData" text NOT NULL, "date" datetime NOT NULL DEFAULT (datetime('now')));
CREATE TABLE "lead" ("id" varchar PRIMARY KEY NOT NULL, "chatflowid" varchar NOT NULL, "chatId" varchar NOT NULL, "name" text, "email" text, "phone" text, "createdDate" datetime NOT NULL DEFAULT (datetime('now')));
CREATE TABLE "document_store_file_chunk" (
                "id" varchar PRIMARY KEY NOT NULL, 
                "docId" varchar NOT NULL, 
                "storeId" varchar NOT NULL, 
                "chunkNo" INTEGER NOT NULL, 
                "pageContent" text, 
                "metadata" text 
            );
CREATE INDEX "IDX_e76bae1780b77e56aab1h2asd4" ON "document_store_file_chunk" ("docId") ;
CREATE INDEX "IDX_e213b811b01405a42309a6a410" ON "document_store_file_chunk" ("storeId") ;
CREATE TABLE "evaluation_run" (
                "id" varchar PRIMARY KEY NOT NULL, 
                "evaluationId" text NOT NULL, 
                "input" text NOT NULL, 
                "expectedOutput" text NOT NULL, 
                "actualOutput" text NOT NULL, 
                "evaluators" text, 
                "llmEvaluators" TEXT DEFAULT NULL,
                "metrics" text NULL,
                "runDate" datetime NOT NULL DEFAULT (datetime('now')), "errors" TEXT NULL DEFAULT '[]');
CREATE TABLE "dataset_row" ("id" varchar PRIMARY KEY NOT NULL, 
                "datasetId" text NOT NULL, 
                "input" text NOT NULL, 
                "output" text NOT NULL, 
                "updatedDate" datetime NOT NULL DEFAULT (datetime('now')), "sequence_no" integer DEFAULT -1);
CREATE TABLE "login_activity" (
                "id" varchar PRIMARY KEY NOT NULL, 
                "username" varchar NOT NULL, 
                "activity_code" integer NOT NULL, 
                "message" varchar NOT NULL, 
                "attemptedDateTime" datetime NOT NULL DEFAULT (datetime('now')), login_mode varchar);
CREATE TABLE "user" (
                "id" uuid default (lower(substr(hex(randomblob(16)), 1, 8) || '-' || substr(hex(randomblob(16)), 9, 4) || '-' || substr('1' || substr(hex(randomblob(16)), 9, 3), 1, 4) || '-' || substr('8' || substr(hex(randomblob(16)), 13, 3), 1, 4) || '-' || substr(hex(randomblob(16)), 17, 12))) primary key,
                "name" varchar(100) not null,
                "email" varchar(255) not null unique,
                "credential" text null,
                "tempToken" text null,
                "tokenExpiry" timestamp null,
                "status" varchar(20) default 'UNVERIFIED' not null,
                "createdDate" timestamp default current_timestamp not null,
                "updatedDate" timestamp default current_timestamp not null,
                "createdBy" uuid not null,
                "updatedBy" uuid not null,
                constraint "fk_createdBy" foreign key ("createdBy") references "user" ("id"),
                constraint "fk_updatedBy" foreign key ("updatedBy") references "user" ("id")
            );
CREATE TABLE "organization" (
                "id" uuid default (lower(substr(hex(randomblob(16)), 1, 8) || '-' || substr(hex(randomblob(16)), 9, 4) || '-' || substr('1' || substr(hex(randomblob(16)), 9, 3), 1, 4) || '-' || substr('8' || substr(hex(randomblob(16)), 13, 3), 1, 4) || '-' || substr(hex(randomblob(16)), 17, 12))) primary key,
                "name" varchar(100) default 'DEFAULT_ORGANIZATION' not null,
                "customerId" varchar(100) null,
                "subscriptionId" varchar(100) null,
                "createdDate" timestamp default current_timestamp not null,
                "updatedDate" timestamp default current_timestamp not null,
                "createdBy" uuid not null,
                "updatedBy" uuid not null,
                constraint "fk_createdBy" foreign key ("createdBy") references "user" ("id"),
                constraint "fk_updatedBy" foreign key ("updatedBy") references "user" ("id")
            );
CREATE TABLE "login_method" (
                "id" uuid default (lower(substr(hex(randomblob(16)), 1, 8) || '-' || substr(hex(randomblob(16)), 9, 4) || '-' || substr('1' || substr(hex(randomblob(16)), 9, 3), 1, 4) || '-' || substr('8' || substr(hex(randomblob(16)), 13, 3), 1, 4) || '-' || substr(hex(randomblob(16)), 17, 12))) primary key,
                "organizationId" uuid null,
                "name" varchar(100) not null,
                "config" text not null,
                "status" varchar(20) default 'ENABLE'  not null,
                "createdDate" timestamp default current_timestamp not null,
                "updatedDate" timestamp default current_timestamp not null,
                "createdBy" uuid null,
                "updatedBy" uuid null,
                constraint "fk_organizationId" foreign key ("organizationId") references "organization" ("id"),
                constraint "fk_createdBy" foreign key ("createdBy") references "user" ("id"),
                constraint "fk_updatedBy" foreign key ("updatedBy") references "user" ("id")
            );
CREATE TABLE "role" (
                "id" uuid default (lower(substr(hex(randomblob(16)), 1, 8) || '-' || substr(hex(randomblob(16)), 9, 4) || '-' || substr('1' || substr(hex(randomblob(16)), 9, 3), 1, 4) || '-' || substr('8' || substr(hex(randomblob(16)), 13, 3), 1, 4) || '-' || substr(hex(randomblob(16)), 17, 12))) primary key,
                "organizationId" uuid null,
                "name" varchar(100) not null,
                "description" text null,
                "permissions" text not null,
                "createdDate" timestamp default current_timestamp not null,
                "updatedDate" timestamp default current_timestamp not null,
                "createdBy" uuid null,
                "updatedBy" uuid null,
                constraint "fk_organizationId" foreign key ("organizationId") references "organization" ("id"),
                constraint "fk_createdBy" foreign key ("createdBy") references "user" ("id"),
                constraint "fk_updatedBy" foreign key ("updatedBy") references "user" ("id")
            );
CREATE TABLE "organization_user" (
                "organizationId" uuid not null,
                "userId" uuid not null,
                "roleId" uuid not null,
                "status" varchar(20) default 'ACTIVE' not null,
                "createdDate" timestamp default current_timestamp not null,
                "updatedDate" timestamp default current_timestamp not null,
                "createdBy" uuid not null,
                "updatedBy" uuid not null,
                constraint "pk_organization_user" primary key ("organizationId", "userId"),
                constraint "fk_organizationId" foreign key ("organizationId") references "organization" ("id"),
                constraint "fk_userId" foreign key ("userId") references "user" ("id"),
                constraint "fk_roleId" foreign key ("roleId") references "role" ("id"),
                constraint "fk_createdBy" foreign key ("createdBy") references "user" ("id"),
                constraint "fk_updatedBy" foreign key ("updatedBy") references "user" ("id")
            );
CREATE TABLE "workspace" (
                "id" uuid default (lower(substr(hex(randomblob(16)), 1, 8) || '-' || substr(hex(randomblob(16)), 9, 4) || '-' || substr('1' || substr(hex(randomblob(16)), 9, 3), 1, 4) || '-' || substr('8' || substr(hex(randomblob(16)), 13, 3), 1, 4) || '-' || substr(hex(randomblob(16)), 17, 12))) primary key,
                "name" varchar(100) not null,
                "description" text null,
                "createdDate" timestamp default current_timestamp not null,
                "updatedDate" timestamp default current_timestamp not null,
                "organizationId" uuid not null,
                "createdBy" uuid not null,
                "updatedBy" uuid not null,
                constraint "fk_organizationId" foreign key ("organizationId") references "organization" ("id"),
                constraint "fk_createdBy" foreign key ("createdBy") references "user" ("id"),
                constraint "fk_updatedBy" foreign key ("updatedBy") references "user" ("id")
            );
CREATE TABLE "workspace_user" (
                "workspaceId" uuid not null,
                "userId" uuid not null,
                "roleId" uuid not null,
                "status" varchar(20) default 'INVITED' not null,
                "lastLogin" timestamp null,
                "createdDate" timestamp default current_timestamp not null,
                "updatedDate" timestamp default current_timestamp not null,
                "createdBy" uuid not null,
                "updatedBy" uuid not null,
                constraint "pk_workspace_user" primary key ("workspaceId", "userId"),
                constraint "fk_workspaceId" foreign key ("workspaceId") references "workspace" ("id"),
                constraint "fk_userId" foreign key ("userId") references "user" ("id"),
                constraint "fk_roleId" foreign key ("roleId") references "role" ("id"),
                constraint "fk_createdBy" foreign key ("createdBy") references "user" ("id"),
                constraint "fk_updatedBy" foreign key ("updatedBy") references "user" ("id")
            );
CREATE TABLE "apikey" (
                "id" varchar PRIMARY KEY NOT NULL, 
                "apiKey" varchar NOT NULL, 
                "apiSecret" varchar NOT NULL, 
                "keyName" varchar NOT NULL, 
                "createdDate" datetime NOT NULL DEFAULT (datetime('now')), 
                "updatedDate" datetime NOT NULL DEFAULT (datetime('now')),
                "workspaceId" varchar,
                FOREIGN KEY ("workspaceId") REFERENCES "workspace"("id")
            );
CREATE TABLE "chat_flow" (
                "id" varchar PRIMARY KEY NOT NULL, 
                "name" varchar NOT NULL, 
                "flowData" text NOT NULL, 
                "deployed" boolean, 
                "isPublic" boolean, 
                "apikeyid" varchar, 
                "chatbotConfig" text, 
                "createdDate" datetime NOT NULL DEFAULT (datetime('now')), 
                "updatedDate" datetime NOT NULL DEFAULT (datetime('now')), 
                "apiConfig" TEXT, 
                "analytic" TEXT, 
                "category" TEXT, 
                "speechToText" TEXT, 
                "type" TEXT, 
                "workspaceId" TEXT, 
                "followUpPrompts" TEXT,
                FOREIGN KEY ("workspaceId") REFERENCES "workspace"("id")
            );
CREATE TABLE "tool" (
                "id" varchar PRIMARY KEY NOT NULL, 
                "name" varchar NOT NULL, 
                "description" text NOT NULL, 
                "color" varchar NOT NULL, 
                "iconSrc" varchar, 
                "schema" text, 
                "func" text, 
                "createdDate" datetime NOT NULL DEFAULT (datetime('now')), 
                "updatedDate" datetime NOT NULL DEFAULT (datetime('now')), 
                "workspaceId" TEXT,
                FOREIGN KEY ("workspaceId") REFERENCES "workspace"("id")
            );
CREATE TABLE "assistant" (
                "id" varchar PRIMARY KEY NOT NULL, 
                "details" text NOT NULL, 
                "credential" varchar NOT NULL, 
                "iconSrc" varchar, 
                "createdDate" datetime NOT NULL DEFAULT (datetime('now')), 
                "updatedDate" datetime NOT NULL DEFAULT (datetime('now')), 
                "workspaceId" TEXT, "type" TEXT,
                FOREIGN KEY ("workspaceId") REFERENCES "workspace"("id")
            );
CREATE TABLE "credential" (
                "id" varchar PRIMARY KEY NOT NULL, 
                "name" varchar NOT NULL, 
                "credentialName" varchar NOT NULL, 
                "encryptedData" text NOT NULL, 
                "createdDate" datetime NOT NULL DEFAULT (datetime('now')), 
                "updatedDate" datetime NOT NULL DEFAULT (datetime('now')), 
                "workspaceId" TEXT,
                FOREIGN KEY ("workspaceId") REFERENCES "workspace"("id")
            );
CREATE TABLE "document_store" (
                "id" varchar PRIMARY KEY NOT NULL, 
                "name" varchar NOT NULL, 
                "description" varchar, 
                "status" varchar NOT NULL, 
                "loaders" text, 
                "whereUsed" text, 
                "updatedDate" datetime NOT NULL DEFAULT (datetime('now')),
                "createdDate" datetime NOT NULL DEFAULT (datetime('now')), 
                "vectorStoreConfig" TEXT, 
                "embeddingConfig" TEXT, 
                "recordManagerConfig" TEXT, 
                "workspaceId" TEXT,
                FOREIGN KEY ("workspaceId") REFERENCES "workspace"("id")
            );
CREATE TABLE "evaluation" (
                "id" varchar PRIMARY KEY NOT NULL, 
                "name" varchar NOT NULL, 
                "chatflowId" text NOT NULL, 
                "chatflowName" text NOT NULL, 
                "datasetId" varchar NOT NULL, 
                "datasetName" varchar NOT NULL, 
                "additionalConfig" text, 
                "status" varchar NOT NULL, 
                "evaluationType" varchar, 
                "average_metrics" text, 
                "runDate" datetime NOT NULL DEFAULT (datetime('now')), 
                "workspaceId" TEXT,
                FOREIGN KEY ("workspaceId") REFERENCES "workspace"("id")
            );
CREATE TABLE "evaluator" (
                "id" varchar PRIMARY KEY NOT NULL, 
                "name" text NOT NULL, 
                "type" varchar, 
                "config" text, 
                "createdDate" datetime NOT NULL DEFAULT (datetime('now')), 
                "updatedDate" datetime NOT NULL DEFAULT (datetime('now')), 
                "workspaceId" TEXT,
                FOREIGN KEY ("workspaceId") REFERENCES "workspace"("id")
            );
CREATE TABLE "dataset" (
                "id" varchar PRIMARY KEY NOT NULL, 
                "name" text NOT NULL, 
                "description" varchar, 
                "createdDate" datetime NOT NULL DEFAULT (datetime('now')), 
                "updatedDate" datetime NOT NULL DEFAULT (datetime('now')), 
                "workspaceId" TEXT,
                FOREIGN KEY ("workspaceId") REFERENCES "workspace"("id")
            );
CREATE TABLE "variable" (
                "id" varchar PRIMARY KEY NOT NULL, 
                "name" text NOT NULL, 
                "value" text NOT NULL, 
                "type" varchar, 
                "createdDate" datetime NOT NULL DEFAULT (datetime('now')), 
                "updatedDate" datetime NOT NULL DEFAULT (datetime('now')), 
                "workspaceId" TEXT,
                FOREIGN KEY ("workspaceId") REFERENCES "workspace"("id")
            );
CREATE TABLE "workspace_shared" (
                "id" varchar PRIMARY KEY NOT NULL, 
                "workspaceId" varchar NOT NULL, 
                "sharedItemId" varchar NOT NULL, 
                "itemType" varchar NOT NULL, 
                "createdDate" datetime NOT NULL DEFAULT (datetime('now')), 
                "updatedDate" datetime NOT NULL DEFAULT (datetime('now')),
                FOREIGN KEY ("workspaceId") REFERENCES "workspace"("id")
            );
CREATE TABLE "custom_template" (
                "id" varchar PRIMARY KEY NOT NULL, 
                "name" varchar NOT NULL, 
                "flowData" text NOT NULL, 
                "description" varchar, 
                "badge" varchar, 
                "framework" varchar, 
                "usecases" varchar, 
                "type" varchar, 
                "updatedDate" datetime NOT NULL DEFAULT (datetime('now')),
                "createdDate" datetime NOT NULL DEFAULT (datetime('now')), 
                "workspaceId" TEXT,
                FOREIGN KEY ("workspaceId") REFERENCES "workspace"("id")
            );
CREATE TABLE "execution" (
            "id" varchar PRIMARY KEY NOT NULL,
            "executionData" text NOT NULL,
            "action" text,
            "state" varchar NOT NULL,
            "agentflowId" varchar NOT NULL,
            "sessionId" varchar NOT NULL,
            "isPublic" boolean,
            "createdDate" datetime NOT NULL DEFAULT (datetime('now')),
            "updatedDate" datetime NOT NULL DEFAULT (datetime('now')),
            "stoppedDate" datetime,
            "workspaceId" varchar,
            FOREIGN KEY ("workspaceId") REFERENCES "workspace"("id")
        );
CREATE INDEX "idx_execution_workspaceId" ON "execution"("workspaceId");
-- migration 1693835579790 Init1693835579790
-- migration 1693920824108 ModifyChatFlow1693920824108
-- migration 1693921865247 ModifyChatMessage1693921865247
-- migration 1693923551694 ModifyCredential1693923551694
-- migration 1693924207475 ModifyTool1693924207475
-- migration 1694090982460 AddApiConfig1694090982460
-- migration 1694432361423 AddAnalytic1694432361423
-- migration 1694657778173 AddChatHistory1694657778173
-- migration 1699325775451 AddAssistantEntity1699325775451
-- migration 1699325775451 AddVariableEntity1699325775451
-- migration 1699481607341 AddUsedToolsToChatMessage1699481607341
-- migration 1699900910291 AddCategoryToChatFlow1699900910291
-- migration 1700271021237 AddFileAnnotationsToChatMessage1700271021237
-- migration 1701788586491 AddFileUploadsToChatMessage1701788586491
-- migration 1706364937060 AddSpeechToText1706364937060
-- migration 1707213619308 AddFeedback1707213619308
-- migration 1709814301358 AddUpsertHistoryEntity1709814301358
-- migration 1710832117612 AddLead1710832117612
-- migration 1711537986113 AddLeadToChatMessage1711537986113
-- migration 1711637331047 AddDocumentStore1711637331047
-- migration 1714548873039 AddEvaluation1714548873039
-- migration 1714548903384 AddDatasets1714548903384
-- migration 1714679514451 AddAgentReasoningToChatMessage1714679514451
-- migration 1714808591644 AddEvaluator1714808591644
-- migration 1715861032479 AddVectorStoreConfigToDocStore1715861032479
-- migration 1716300000000 AddTypeToChatFlow1716300000000
-- migration 1720230151480 AddApiKey1720230151480
-- migration 1720230151482 AddAuthTables1720230151482
-- migration 1720230151484 AddWorkspace1720230151484
-- migration 1721078251523 AddActionToChatMessage1721078251523
-- migration 1725629836652 AddCustomTemplate1725629836652
-- migration 1726156258465 AddArtifactsToChatMessage1726156258465
-- migration 1726654922034 AddWorkspaceShared1726654922034
-- migration 1726655750383 AddWorkspaceIdToCustomTemplate1726655750383
-- migration 1726666294213 AddFollowUpPrompts1726666294213
-- migration 1727798417345 AddOrganization1727798417345
-- migration 1729130948686 LinkWorkspaceId1729130948686
-- migration 1729133111652 LinkOrganizationId1729133111652
-- migration 1730519457880 AddSSOColumns1730519457880
-- migration 1733011290987 AddTypeToAssistant1733011290987
-- migration 1733752119696 AddSeqNoToDatasetRow1733752119696
-- migration 1734074497540 AddPersonalWorkspace1734074497540
-- migration 1737076223692 RefactorEnterpriseDatabase1737076223692
-- migration 1738090872625 AddExecutionEntity1738090872625
-- migration 1743758056188 FixOpenSourceAssistantTable1743758056188
-- migration 1744964560174 AddErrorToEvaluationRun1744964560174
-- migration 1746862866554 ExecutionLinkWorkspaceId1746862866554
-- role fc7ff71b-01b8-1b2c-8b7c-04ebb6ef092b|owner|Has full control over the organization.|["organization","workspace"]
-- role de230436-4623-1056-8c42-05e7e0ce43d9|member|Has limited control over the organization.|[]
-- role 9bfb595c-bee2-1fd0-8414-ed2846b05122|personal workspace|Has full control over the personal workspace|[ "chatflows:view", "chatflows:create", "chatflows:update", "chatflows:duplicate", "chatflows:delete", "chatflows:export", "chatflows:import", "chatflows:config", "chatflows:domains", "agentflows:view", "agentflows:create", "agentflows:update", "agentflows:duplicate", "agentflows:delete", "agentflows:export", "agentflows:import", "agentflows:config", "agentflows:domains", "tools:view", "tools:create", "tools:update", "tools:delete", "tools:export", "assistants:view", "assistants:create", "assistants:update", "assistants:delete", "credentials:view", "credentials:create", "credentials:update", "credentials:delete", "credentials:share", "variables:view", "variables:create", "variables:update", "variables:delete", "apikeys:view", "apikeys:create", "apikeys:update", "apikeys:delete", "apikeys:import", "documentStores:view", "documentStores:create", "documentStores:update", "documentStores:delete", "documentStores:add-loader", "documentStores:delete-loader", "documentStores:preview-process", "documentStores:upsert-config", "datasets:view", "datasets:create", "datasets:update", "datasets:delete", "evaluators:view", "evaluators:create", "evaluators:update", "evaluators:delete", "evaluations:view", "evaluations:create", "evaluations:update", "evaluations:delete", "evaluations:run", "templates:marketplace", "templates:custom", "templates:custom-delete", "templates:toolexport", "templates:flowexport", "templates:custom-share", "workspace:export", "workspace:import", "executions:view", "executions:delete" ]
