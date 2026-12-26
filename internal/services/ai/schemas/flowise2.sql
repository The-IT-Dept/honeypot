CREATE TABLE "migrations" ("id" integer PRIMARY KEY AUTOINCREMENT NOT NULL, "timestamp" bigint NOT NULL, "name" varchar NOT NULL);
CREATE TABLE sqlite_sequence(name,seq);
CREATE TABLE "chat_flow" ("id" varchar PRIMARY KEY NOT NULL, "name" varchar NOT NULL, "flowData" text NOT NULL, "deployed" boolean, "isPublic" boolean, "apikeyid" varchar, "chatbotConfig" text, "createdDate" datetime NOT NULL DEFAULT (datetime('now')), "updatedDate" datetime NOT NULL DEFAULT (datetime('now')), "apiConfig" TEXT, "analytic" TEXT, "category" TEXT, "speechToText" TEXT, "type" TEXT, "followUpPrompts" TEXT);
CREATE TABLE "credential" ("id" varchar PRIMARY KEY NOT NULL, "name" varchar NOT NULL, "credentialName" varchar NOT NULL, "encryptedData" text NOT NULL, "createdDate" datetime NOT NULL DEFAULT (datetime('now')), "updatedDate" datetime NOT NULL DEFAULT (datetime('now')));
CREATE TABLE "tool" ("id" varchar PRIMARY KEY NOT NULL, "name" varchar NOT NULL, "description" text NOT NULL, "color" varchar NOT NULL, "iconSrc" varchar, "schema" text, "func" text, "createdDate" datetime NOT NULL DEFAULT (datetime('now')), "updatedDate" datetime NOT NULL DEFAULT (datetime('now')));
CREATE TABLE "assistant" ("id" varchar PRIMARY KEY NOT NULL, "details" text NOT NULL, "credential" varchar NOT NULL, "iconSrc" varchar, "createdDate" datetime NOT NULL DEFAULT (datetime('now')), "updatedDate" datetime NOT NULL DEFAULT (datetime('now')), "type" TEXT);
CREATE TABLE "variable" ("id" varchar PRIMARY KEY NOT NULL, "name" text NOT NULL, "value" text NOT NULL, "type" varchar, "createdDate" datetime NOT NULL DEFAULT (datetime('now')), "updatedDate" datetime NOT NULL DEFAULT (datetime('now')));
CREATE TABLE "chat_message" ("id" varchar PRIMARY KEY NOT NULL, "role" varchar NOT NULL, "chatflowid" varchar NOT NULL, "content" text NOT NULL, "sourceDocuments" text, "usedTools" text, "fileAnnotations" text, "fileUploads" text, "createdDate" datetime NOT NULL DEFAULT (datetime('now')), "chatType" VARCHAR NOT NULL DEFAULT 'INTERNAL', "chatId" VARCHAR NOT NULL, "memoryType" VARCHAR, "sessionId" VARCHAR, "leadEmail" TEXT, "agentReasoning" TEXT, "action" TEXT, "artifacts" TEXT, "followUpPrompts" TEXT);
CREATE INDEX "IDX_e574527322272fd838f4f0f3d3" ON "chat_message" ("chatflowid") ;
CREATE TABLE "chat_message_feedback" ("id" varchar PRIMARY KEY NOT NULL, "chatflowid" varchar NOT NULL, "chatId" varchar NOT NULL, "messageId" varchar NOT NULL, "rating" varchar NOT NULL, "content" text, "createdDate" datetime NOT NULL DEFAULT (datetime('now')));
CREATE TABLE "upsert_history" ("id" varchar PRIMARY KEY NOT NULL, "chatflowid" varchar NOT NULL, "result" text NOT NULL, "flowData" text NOT NULL, "date" datetime NOT NULL DEFAULT (datetime('now')));
CREATE TABLE "lead" ("id" varchar PRIMARY KEY NOT NULL, "chatflowid" varchar NOT NULL, "chatId" varchar NOT NULL, "name" text, "email" text, "phone" text, "createdDate" datetime NOT NULL DEFAULT (datetime('now')));
CREATE TABLE "document_store" (
                "id" varchar PRIMARY KEY NOT NULL, 
                "name" varchar NOT NULL, 
                "description" varchar, 
                "status" varchar NOT NULL, 
                "loaders" text, 
                "whereUsed" text, 
                "updatedDate" datetime NOT NULL DEFAULT (datetime('now')),
                "createdDate" datetime NOT NULL DEFAULT (datetime('now')), "vectorStoreConfig" TEXT, "embeddingConfig" TEXT, "recordManagerConfig" TEXT);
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
CREATE TABLE "apikey" ("id" varchar PRIMARY KEY NOT NULL, 
                "apiKey" varchar NOT NULL, 
                "apiSecret" varchar NOT NULL, 
                "keyName" varchar NOT NULL, 
                "updatedDate" datetime NOT NULL DEFAULT (datetime('now')));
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
                "createdDate" datetime NOT NULL DEFAULT (datetime('now')));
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
-- migration 1714679514451 AddAgentReasoningToChatMessage1714679514451
-- migration 1715861032479 AddVectorStoreConfigToDocStore1715861032479
-- migration 1716300000000 AddTypeToChatFlow1716300000000
-- migration 1720230151480 AddApiKey1720230151480
-- migration 1721078251523 AddActionToChatMessage1721078251523
-- migration 1725629836652 AddCustomTemplate1725629836652
-- migration 1726156258465 AddArtifactsToChatMessage1726156258465
-- migration 1726666294213 AddFollowUpPrompts1726666294213
-- migration 1733011290987 AddTypeToAssistant1733011290987
