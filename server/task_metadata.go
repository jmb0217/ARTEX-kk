package server

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

const (
	maxTaskNameRunes           = 200
	maxTaskMetadataRequestSize = 16 << 10
)

// sectsyncUserIDRe 校验 SECTS 工号形态：纯数字（如 23001056）。
var sectsyncUserIDRe = regexp.MustCompile(`^[0-9]+$`)

// updateTaskMetadata updates editable metadata and live task policies.
func (s *Server) updateTaskMetadata(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	if _, ok := s.m.Task(taskID); !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxTaskMetadataRequestSize)
	var request struct {
		Name              *string `json:"name"`
		Remark            *string `json:"remark"`
		Pinned            *bool   `json:"pinned"`
		ShareGlobalAssets *bool   `json:"share_global_assets"`
		WorkerCount       *int    `json:"worker_count"`
		// SectsyncUserID SECTS 工单负责人工号；空串=清除，nil=不改。
		SectsyncUserID *string `json:"sectsync_user_id"`
	}
	if err := decode(r, &request); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "请求正文过大")
		} else {
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	if request.Name == nil && request.Pinned == nil && request.Remark == nil && request.ShareGlobalAssets == nil && request.WorkerCount == nil && request.SectsyncUserID == nil {
		writeErr(w, http.StatusBadRequest, "至少需要提供 name、pinned、remark、share_global_assets、worker_count 或 sectsync_user_id")
		return
	}
	if request.WorkerCount != nil && (*request.WorkerCount < 0 || *request.WorkerCount > db.MaxTaskWorkerCount) {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("worker_count 必须在 0 到 %d 之间", db.MaxTaskWorkerCount))
		return
	}
	if request.Name != nil {
		name := strings.TrimSpace(*request.Name)
		if name == "" {
			writeErr(w, http.StatusBadRequest, "任务名称不能为空")
			return
		}
		if utf8.RuneCountInString(name) > maxTaskNameRunes {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("任务名称最多 %d 个字符", maxTaskNameRunes))
			return
		}
		request.Name = &name
	}

	if request.Remark != nil {
		remark, err := normalizeRemark(*request.Remark)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		request.Remark = &remark
	}
	if request.SectsyncUserID != nil {
		uid := strings.TrimSpace(*request.SectsyncUserID)
		// 工号会进 SECTS 的 userId 查询参数，限制为数字+常见工号形态，防注入怪异字符。
		if uid != "" && (len(uid) > 32 || !sectsyncUserIDRe.MatchString(uid)) {
			writeErr(w, http.StatusBadRequest, "工号格式无效（应为数字工号，如 23001056）")
			return
		}
		request.SectsyncUserID = &uid
	}
	task, err := s.m.UpdateTaskMetadata(taskID, db.TaskPatch{Name: request.Name, Pinned: request.Pinned, Remark: request.Remark, ShareGlobalAssets: request.ShareGlobalAssets, WorkerCount: request.WorkerCount, SectsyncUserID: request.SectsyncUserID})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if task == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	if request.WorkerCount != nil {
		s.engine.ReconcileWorkers(task)
	}
	dto := taskDTO(task, s.resolvedTaskStatus(task))
	dto.WorkerActualCount, dto.WorkerTargetCount = s.engine.WorkerCounts(task)
	writeJSON(w, http.StatusOK, dto)
}
