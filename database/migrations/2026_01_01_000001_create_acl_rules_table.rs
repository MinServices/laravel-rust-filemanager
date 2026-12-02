use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("acl_rules", |table| {
            table.id();
            table.string("user_id").nullable().index();
            table.string("disk");
            table.string("path");
            table.tiny_integer("access");
            table.timestamps();
            table.index(["user_id", "disk"]);
        })
        .await
}
