use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("file_systems", |table| {
            table.id();
            table.string("disk").length(64);
            table.string("path").length(700);
            table.string("name");
            table.string("entry_type");
            table.string("extension").nullable();
            table.string("mime_type").nullable();
            table.big_integer("size").default(0);
            table.string("visibility").default("public");
            table.timestamps();
            table.unique(["disk", "path"]);
        })
        .await
}
