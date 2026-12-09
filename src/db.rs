use sea_orm::entity::prelude::*;
use sea_orm::{ActiveValue::Set, Database, DatabaseConnection, Schema};

#[derive(Clone, Debug, PartialEq, DeriveEntityModel, serde::Serialize)]
#[sea_orm(table_name = "handler")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i32,
    #[sea_orm(unique)]
    pub key: String,
    pub code: String,
    pub created_at: DateTimeWithTimeZone,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}

pub async fn connect(database_url: &str) -> anyhow::Result<DatabaseConnection> {
    let db = Database::connect(database_url).await?;
    Schema::new(db.get_database_backend())
        .builder()
        .register(Entity)
        .sync(&db)
        .await?;
    Ok(db)
}

pub async fn insert_handler(db: &DatabaseConnection, key: &str, code: &str) -> anyhow::Result<()> {
    let row = ActiveModel {
        key: Set(key.to_owned()),
        code: Set(code.to_owned()),
        created_at: Set(chrono::Utc::now().into()),
        ..Default::default()
    };
    row.insert(db).await?;
    Ok(())
}

pub async fn get_handler(db: &DatabaseConnection, key: &str) -> anyhow::Result<Option<Model>> {
    Ok(Entity::find().filter(Column::Key.eq(key)).one(db).await?)
}
