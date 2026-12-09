from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from ..models import Achievement, Threat, ThreatReward, UrlCheck, User, UserAchievement

LEVELS = (
    (0, "Новичок"),
    (100, "Исследователь"),
    (400, "Аналитик"),
    (1000, "Охотник за угрозами"),
    (2500, "Защитник сети"),
    (5000, "Эксперт по безопасности"),
)
THREAT_XP = 100


def lock_user(db: Session, user_id: int):
    return db.scalar(
        select(User)
        .where(User.id == user_id)
        .with_for_update(key_share=True)
        .execution_options(populate_existing=True)
    )


def metrics(db: Session, user_id: int) -> dict[str, int]:
    return {
        "checks": db.scalar(select(func.count()).select_from(UrlCheck).where(UrlCheck.user_id == user_id)),
        "confirmed": db.scalar(
            select(func.count()).select_from(ThreatReward).join(Threat).where(Threat.reported_by == user_id)
        ),
    }


def unlock(db: Session, user_id: int):
    totals = metrics(db, user_id)
    for achievement in db.scalars(select(Achievement)):
        if totals[achievement.condition_type] >= achievement.condition_value:
            db.execute(
                insert(UserAchievement)
                .values(
                    user_id=user_id,
                    achievement_id=achievement.id,
                    xp_awarded=achievement.xp_reward,
                )
                .on_conflict_do_nothing(index_elements=["user_id", "achievement_id"])
            )


def achievements_view(db: Session, user_id: int, *, totals: dict[str, int] | None = None) -> list:
    if totals is None:
        totals = metrics(db, user_id)
    rows = db.execute(
        select(Achievement, UserAchievement)
        .outerjoin(
            UserAchievement,
            (UserAchievement.achievement_id == Achievement.id) & (UserAchievement.user_id == user_id),
        )
        .order_by(Achievement.id)
    )
    return [
        {
            "id": item.id,
            "name": item.name,
            "description": item.description,
            "icon": item.icon,
            "xp": earned.xp_awarded if earned else item.xp_reward,
            "target": item.condition_value,
            "progress": min(totals[item.condition_type], item.condition_value),
            "unlocked_at": earned.unlocked_at if earned else None,
        }
        for item, earned in rows
    ]


def level_view(db: Session, user_id: int) -> dict:
    rewards = db.scalar(
        select(func.coalesce(func.sum(ThreatReward.amount), 0))
        .join(Threat)
        .where(Threat.reported_by == user_id)
    )
    bonus = db.scalar(
        select(func.coalesce(func.sum(UserAchievement.xp_awarded), 0)).where(
            UserAchievement.user_id == user_id
        )
    )
    total = rewards + bonus
    index = max(index for index, (threshold, _) in enumerate(LEVELS) if total >= threshold)
    minimum, name = LEVELS[index]
    next_level = LEVELS[index + 1][0] if index + 1 < len(LEVELS) else None
    return {"number": index + 1, "name": name, "xp": total, "minimum": minimum, "next": next_level}
